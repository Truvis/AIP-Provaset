/* Additions to the script of the present console: the colour theme, density and
   text size of a person, and the live preview of the accent of an organisation.
   Every page works without it: then the server writes the attributes on <html>. */
(() => {
  "use strict";
  const root = document.documentElement;
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const store = { get: (k, d) => { try { return localStorage.getItem(k) || d; } catch { return d; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } } };
  const THEMES = ["harbour", "moss", "plum", "clay", "slate", "linen", "contrast"];
  const q = new URLSearchParams(location.search);
  const palette = q.get("palette") || store.get("palette", "");
  const theme = q.get("theme") || store.get("theme", "");
  if (THEMES.includes(palette)) root.dataset.palette = palette;
  if (theme === "light" || theme === "dark") root.dataset.theme = theme;
  if (store.get("density", "") === "compact") root.dataset.density = "compact";
  if (store.get("text", "") === "large") root.dataset.text = "large";
  root.classList.add("js");
  document.addEventListener("DOMContentLoaded", () => {
    $$("[data-theme-next]").forEach((b) => b.addEventListener("click", () => {
      const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark"; store.set("theme", root.dataset.theme);
      $$("[data-theme-pick]").forEach((p) => { p.checked = p.value === root.dataset.theme; });
    }));
    $$("[data-palette-pick]").forEach((p) => {
      p.checked = p.value === (root.dataset.palette || "harbour");
      p.addEventListener("change", () => { root.dataset.palette = p.value; store.set("palette", p.value); });
    });
    $$("[data-theme-pick]").forEach((p) => {
      p.checked = p.value === (root.dataset.theme || "system");
      p.addEventListener("change", () => { if (p.value === "system") delete root.dataset.theme; else root.dataset.theme = p.value; store.set("theme", p.value); });
    });
    for (const [key, off] of [["density", "normal"], ["text", "normal"]]) $$(`[data-${key}-pick]`).forEach((p) => {
      p.checked = p.value === (root.dataset[key] || off);
      p.addEventListener("change", () => { if (p.value === off) delete root.dataset[key]; else root.dataset[key] = p.value; store.set(key, p.value); });
    });
    $$("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
      const code = b.parentElement.querySelector("code"), label = b.querySelector("span"), was = label.textContent;
      try { await navigator.clipboard.writeText(code.textContent); label.textContent = "Copied"; }
      catch { const r = document.createRange(); r.selectNodeContents(code); const s = getSelection(); s.removeAllRanges(); s.addRange(r); label.textContent = "Selected"; }
      setTimeout(() => { label.textContent = was; }, 1600);
    }));
    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey || document.activeElement.matches('input:not([type="radio"], [type="checkbox"]), textarea, select')) return;
      const f = document.getElementById("find"); if (f) { ev.preventDefault(); f.focus(); }
    });
    // in a narrow window the filters start closed, and the view that is open is in sight
    if (matchMedia("(max-width: 860px)").matches) $$("details.filterbox").forEach((d) => { d.open = false; });
    $$(".views, .segs, .tabs").forEach((n) => { const a = n.querySelector("[aria-current]"); if (a && n.scrollWidth > n.clientWidth) n.scrollLeft = a.offsetLeft - n.offsetLeft - 24; });
    // one menu at a time, Escape closes it
    document.addEventListener("click", (ev) => $$("details.menu[open]").forEach((m) => { if (!m.contains(ev.target)) m.open = false; }));
    document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") $$("details.menu[open]").forEach((m) => { m.open = false; m.querySelector("summary").focus(); }); });
  });
})();
