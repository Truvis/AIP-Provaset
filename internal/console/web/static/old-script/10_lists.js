/* Selection. A box stands for one item, or for data-n items when it is a group whose rows are not on the page. In a list
   of findings data-item is the machine, so that the machines are counted once. Without a script the bar is always there. */
P.select = (form) => {
  const bar = P.$(".bulk", form), out = bar && P.$("[data-count]", bar);
  if (!out || !bar.dataset.noun) return;
  const [one, many] = bar.dataset.noun.split("|"), boxes = () => P.$$("input[data-item]", form), key = (r) => r.name + "=" + r.value;
  const show = () => {
    // A machine with two tags stands in two groups and counts once.
    const on = [...new Map(boxes().filter((r) => r.checked).map((r) => [key(r), r])).values()], n = on.reduce((s, r) => s + Number(r.dataset.n || 1), 0);
    // A group without its rows does not know its machines, so none are counted then.
    const names = one === "finding" && on.every((r) => r.dataset.item && !r.dataset.n) ? new Set(on.map((r) => r.dataset.item)).size : 0;
    out.textContent = P.count(n, one, many) + (names ? ` on ${P.count(names, "machine", "machines")}` : "") + " selected";
    bar.hidden = !on.length;
    P.$$("input[data-all]", form).forEach((a) => { const own = P.$$("input[data-item]", a.closest("table")), k = own.filter((x) => x.checked).length; a.checked = k > 0 && k === own.length; a.indeterminate = k > 0 && k < own.length; });
  };
  form.addEventListener("change", (ev) => {
    const list = ev.target.matches("[data-all]") ? P.$$("input[data-item]", ev.target.closest("table")) : ev.target.matches("[data-item]") ? [ev.target] : [];
    if (ev.target.matches("[data-all]")) list.forEach((x) => { x.checked = ev.target.checked; });
    // The other boxes of the same thing follow.
    const to = new Map(list.map((r) => [key(r), r.checked]));
    boxes().forEach((r) => { const c = to.get(key(r)); if (c !== undefined) r.checked = c; });
    show();
  });
  show();
};
P.ready(() => P.$$("[data-select]").forEach(P.select));

/* The drawer: with "Open beside the list" on, a finding opens next to its list. The page of the finding marks the parts
   that the drawer shows with data-part. When it cannot be fetched, the link goes its usual way. */
P.ready(() => {
  const sw = P.$("[data-beside]"), frame = P.$("#drawer-frame");
  if (!sw || !frame) return;
  const on = () => sw.checked && innerWidth >= 1024;
  let last = null, turn = 0;
  sw.checked = P.store.get("beside", "0") === "1";
  sw.addEventListener("change", () => P.store.set("beside", sw.checked ? "1" : "0"));
  const close = () => { const d = P.$(".drawer"); if (d) d.remove(); P.$$("tr.here").forEach((r) => r.classList.remove("here")); if (last) last.focus(); last = null; };
  const open = async (a) => {
    const mine = ++turn;
    let doc;
    try {
      const r = await fetch(a.href, { credentials: "same-origin", headers: { "X-Part": "drawer" } });
      if (!r.ok) throw new Error(String(r.status));
      doc = P.parse(await r.text());
    } catch { location.assign(a.href); return; }
    if (mine !== turn) return; // another one was opened since
    const parts = P.$$("[data-part]", doc);
    if (!parts.length) { location.assign(a.href); return; }
    close(); last = a; a.closest("tr").classList.add("here"); P.icons(doc);
    const rows = P.$$("a[data-open]").filter((x) => x.offsetParent), i = rows.indexOf(a), d = frame.content.cloneNode(true).firstElementChild, body = P.$(".db", d);
    parts.forEach((p) => {
      const c = document.importNode(p, true);
      P.$$("[id]", c).concat(c).forEach((x) => { x.removeAttribute("id"); x.removeAttribute("data-poll"); });
      P.$$("label[for]", c).forEach((l) => { const f = l.parentElement.querySelector("input,select,textarea"); if (f) { f.setAttribute("aria-label", l.textContent); l.removeAttribute("for"); } });
      P.$$("[aria-describedby]", c).forEach((x) => x.removeAttribute("aria-describedby"));
      if (c.matches("header")) { const h = P.$("h1", c), t = document.createElement("h2"); t.append(...h.childNodes); h.replaceWith(t); }
      body.append(c);
    });
    P.$("[data-full]", d).href = a.href; P.$("[data-pos]", d).textContent = `${i + 1} of ${rows.length} shown`;
    const step = (sel, to) => { const b = P.$(sel, d); if (rows[to]) b.addEventListener("click", () => open(rows[to])); else b.disabled = true; };
    step("[data-up]", i - 1); step("[data-down]", i + 1);
    P.$("[data-close]", d).addEventListener("click", close); document.body.append(d); P.$("[data-close]", d).focus();
    a.closest("tr").scrollIntoView({ block: "nearest" });
  };
  document.addEventListener("click", (ev) => {
    const a = ev.target.closest("a[data-open]");
    if (a && on() && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && ev.button === 0) { ev.preventDefault(); open(a); }
  });
});
