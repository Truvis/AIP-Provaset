/* Provaset console. Every page works without this file. The parts in static/script are joined to one, in the order of
   their names, and an area of the console has a part of its own. No library, no inline code, no eval, no request to
   another host. It reads data attributes and nothing else: docs/CONSOLE_API.md section 6.7. */
"use strict";

/* What every part can use. A part begins with P.ready(() => { ... }). */
const P = (() => {
  const root = document.documentElement;
  // The script stands in the head, so that what needs it is there at the first paint.
  root.classList.add("js");
  const store = {
    get: (k, d) => { try { return localStorage.getItem(k) || d; } catch { return d; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } },
  };
  return {
    root, store,
    $: (s, el = document) => el.querySelector(s),
    $$: (s, el = document) => [...el.querySelectorAll(s)],
    count: (n, one, many) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`,
    // A question that the page asks by itself. The header says so, and the session does not live longer for it.
    live: (url) => fetch(url, { credentials: "same-origin", cache: "no-store", headers: { "Provaset-Live": "1" } }),
    parse: (text) => new DOMParser().parseFromString(text, "text/html"),
    ready: (f) => document.addEventListener("DOMContentLoaded", f),
    // What came later gets the icons that the page does not have yet.
    icons: (doc) => { const here = document.getElementById("icons"); if (here) doc.querySelectorAll("symbol").forEach((s) => { if (!document.getElementById(s.id)) here.append(document.importNode(s, true)); }); },
  };
})();

/* The look. The server has written it into the page. A change shows at once, and the account keeps it. Before the
   sign-in a cookie does, which the server reads for the next page. */
P.ready(() => P.$$("form[data-look]").forEach((form) => form.addEventListener("change", (ev) => {
  const i = ev.target.closest("[data-set]");
  if (!i) return;
  if (i.value === "system" || i.value === "comfortable") delete P.root.dataset[i.dataset.set]; else P.root.dataset[i.dataset.set] = i.value;
  const v = new URLSearchParams(new FormData(form));
  if (form.method === "post") fetch(form.action, { method: "POST", credentials: "same-origin", headers: { "Provaset-Live": "1" }, body: v }).catch(() => { /* the button of the page of the appearance still works */ });
  else document.cookie = `__Host-look=${v.get("palette")}.${v.get("mode")}.${v.get("density")}; Path=/; Secure; SameSite=Lax; Max-Age=31536000`;
})));

/* What a mark or a day says. The same numbers stand in the table or the list beside it. */
P.ready(() => {
  const tip = document.createElement("div");
  tip.id = "tip"; tip.hidden = true; tip.setAttribute("aria-hidden", "true");
  document.body.append(tip);
  document.addEventListener("pointermove", (ev) => {
    const t = ev.target.closest && ev.target.closest("[data-tip]");
    if (!t) { tip.hidden = true; return; }
    const [a, b] = t.dataset.tip.split("|"), s = document.createElement("b");
    s.textContent = b || a; tip.replaceChildren(s, b ? a : ""); tip.hidden = false;
    tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px";
    tip.style.top = (ev.clientY + 20 + tip.offsetHeight > innerHeight ? ev.clientY - tip.offsetHeight - 10 : ev.clientY + 20) + "px";
  });
  P.root.addEventListener("pointerleave", () => { tip.hidden = true; });
});

/* Copy buttons, also of what comes later. */
document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-copy]");
  if (!b) return;
  const code = P.$("code", b.parentElement), label = P.$("span", b), was = label.textContent;
  try { await navigator.clipboard.writeText(code.textContent); label.textContent = "Copied"; }
  catch { getSelection().selectAllChildren(code); label.textContent = "Selected"; }
  setTimeout(() => { label.textContent = was; }, 1600);
});

/* Menus and single keys. The keys can be switched off on the page of the account (WCAG 2.1.4). */
P.ready(() => {
  const box = P.$("[data-keys]");
  if (box) { box.checked = P.store.get("keys", "on") === "on"; box.addEventListener("change", () => P.store.set("keys", box.checked ? "on" : "off")); }
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const m = P.$("details.menu[open]");
      if (m) { m.open = false; P.$("summary", m).focus(); return; }
      const c = P.$("[data-close]"); if (c) c.click();
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey || P.store.get("keys", "on") !== "on" || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
    if (ev.key === "/") { const f = P.$("[data-find]"); if (f && f.offsetParent) { ev.preventDefault(); f.focus(); } }
    const to = { "[": "prev", "]": "next" }[ev.key], link = to && P.$(`a[rel="${to}"]`);
    if (link) link.click();
  });
  /* A menu that would leave the window opens to the other side. */
  document.addEventListener("toggle", (ev) => {
    const d = ev.target, pop = d.matches("details.menu") && P.$(".pop", d);
    if (!pop) return;
    d.classList.remove("flip");
    const r = pop.getBoundingClientRect();
    if (d.open && (r.left < 0 || r.right > P.root.clientWidth)) d.classList.add("flip");
  }, true);
  document.addEventListener("click", (ev) => P.$$("details.menu[open]").forEach((d) => { if (!d.contains(ev.target)) d.open = false; }));
});

P.ready(() => {
  /* After a form that was refused the reader stands on the summary of what is wrong. */
  const f = P.$("[data-focus]"); if (f) f.focus();
  /* A choice that does not fit is scrolled to what is chosen. */
  P.$$(".seg [aria-current], .tabs [aria-current]").forEach((a) => { const b = a.parentElement; if (b.scrollWidth > b.clientWidth) b.scrollLeft = a.offsetLeft - b.offsetLeft - 40; });
  /* On a wide window the filters at the side always show. Where the style sheet cannot do that, the script opens them. */
  if (!CSS.supports("selector(::details-content)") && innerWidth > 1240) P.$$("details.filterbox").forEach((d) => { d.open = true; });
  /* The parts of a long page: the one that is in view is marked in the bar that stays. */
  const links = P.$$(".stay nav a");
  if (!links.length || !window.IntersectionObserver) return;
  const by = new Map(links.map((a) => [P.$(a.getAttribute("href")), a])), seen = new Set();
  const o = new IntersectionObserver((list) => {
    list.forEach((x) => (x.isIntersecting ? seen.add(x.target) : seen.delete(x.target)));
    const first = [...by.keys()].find((x) => seen.has(x));
    links.forEach((a) => a.removeAttribute("aria-current")); if (first) by.get(first).setAttribute("aria-current", "true");
  }, { rootMargin: "-70px 0px -55% 0px" });
  by.forEach((_, el) => el && o.observe(el));
});
