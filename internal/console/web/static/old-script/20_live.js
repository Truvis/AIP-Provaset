/* Pages that show work while it goes on. Every question that such a page asks has the header of a live request. */

/* A part of the page that came later gets what the page had from the start. */
P.adopt = (old, now) => {
  const part = document.adoptNode(now);
  P.$$("details[id][open]", old).forEach((d) => { const x = P.$$("details[id]", part).find((y) => y.id === d.id); if (x) x.open = true; }); // what was opened stays open
  P.$$("[data-select]", part).forEach(P.select); old.replaceWith(part);
};

/* A scan. The page asks a small JSON address every 2 seconds. Numbers, marks and the rows of the machines that are being
   checked change in place. What is true only while it runs, [data-while], is hidden at the end. The other sections,
   [data-refresh], are taken from the page itself, at most every 6 seconds and never while the focus is in them. */
P.ready(() => {
  const box = P.$("[data-progress]");
  if (!box) return;
  const MARK = { x: "k-x", v: "k-v", u: "k-u", k: "k-o", n: "k-n", r: "k-i", w: "k-t" };
  const marks = P.$(".cells", box), say = P.$("[data-say]", box), body = P.$('[data-rows="run"]', box), row = P.$('template[data-row="run"]', box);
  let misses = 0, last = null, refreshed = Date.now(), quarter = null;
  const put = (key, n) => P.$$(`[data-num="${key}"]`, box).forEach((x) => { const t = n.toLocaleString("en"); if (x.textContent !== t) x.textContent = t; });
  const notice = (name) => {
    if (P.$(`.flash[data-notice="${name}"]`, box)) return;
    P.$$(".flash[data-notice]", box).forEach((f) => f.remove());
    const t = P.$(`template[data-notice="${name}"]`, box);
    if (t) { const f = t.content.firstElementChild.cloneNode(true); f.dataset.notice = name; box.prepend(f); }
  };
  const rows = (targets) => {
    const keep = new Set();
    // A machine that has a row keeps it until it is done, so that the table does not jump. Others come while there is room.
    const most = Number(body.dataset.most) || targets.length, has = new Set(P.$$("tr[data-target]", body).map((r) => r.dataset.target));
    targets.filter((t) => t.state === "running").sort((a, b) => has.has(b.id) - has.has(a.id)).slice(0, most).forEach((t) => {
      let tr = P.$$("tr[data-target]", body).find((r) => r.dataset.target === t.id);
      if (!tr) {
        tr = row.content.firstElementChild.cloneNode(true);
        tr.dataset.target = t.id;
        P.$('[data-f="name"]', tr).textContent = t.name;
        P.$('[data-f="link"]', tr).href = box.dataset.machines + encodeURIComponent(t.id);
        body.append(tr);
      }
      keep.add(tr);
      P.$('[data-f="step"]', tr).textContent = t.phase.charAt(0).toLowerCase() + t.phase.slice(1);
      P.$('[data-f="n"]', tr).textContent = t.step;
      P.$('[data-f="since"]', tr).textContent = t.since;
    });
    P.$$("tr", body).forEach((tr) => { if (!keep.has(tr)) tr.remove(); });
  };
  const refresh = async () => {
    refreshed = Date.now();
    const res = await P.live(location.href);
    if (!res.ok) return;
    const doc = P.parse(await res.text());
    P.icons(doc);
    P.$$("[data-refresh]", box).forEach((old) => { const now = doc.getElementById(old.id); if (now && !old.contains(document.activeElement)) P.adopt(old, now); });
  };
  const draw = (p) => {
    put("done", p.done); put("failed", p.failed);
    Object.entries(p.counts).forEach(([k, n]) => put(k, n));
    [...p.marks].forEach((m, i) => { const t = marks.children[i]; if (t && !t.classList.contains(MARK[m])) { t.className = MARK[m]; t.removeAttribute("data-tip"); } });
    rows(p.targets);
    const q = Math.floor((p.done / p.total) * 4);
    if (quarter !== null && q > quarter) say.textContent = `${p.done} of ${p.total} machines are done, ${p.failed} could not be checked.`;
    quarter = q;
  };
  const ask = async () => {
    if (!document.hidden) {
      try {
        const res = await P.live(box.dataset.progress);
        if (res.status === 401) { notice("signed-out"); return; }
        if (!res.ok) throw new Error(String(res.status));
        const p = await res.json();
        if (misses) { misses = 0; P.$$(".flash[data-notice]", box).forEach((f) => f.remove()); }
        draw(p);
        if (p.state !== "running" && p.state !== "queued") { await refresh(); P.$$("[data-while]").forEach((x) => { x.hidden = true; }); notice("ended"); return; }
        if (last !== null && last !== p.done && Date.now() - refreshed > 6000) { last = p.done; await refresh(); }
        if (last === null) last = p.done;
      } catch { misses += 1; if (misses === 3) notice("lost"); }
    }
    setTimeout(ask, misses ? 10000 : 2000);
  };
  setTimeout(ask, 2000);
});

/* Short work: an access check, a search for machines, a report, one finding that is checked again. The page is asked for
   its own parts [data-poll] every 3 seconds, until the server sends them without the attribute. A live region keeps its
   place and gets new content, so that a reader says it. */
P.ready(() => {
  const parts = () => P.$$("[data-poll][id]");
  if (!parts().length) return;
  const ask = async () => {
    if (!document.hidden) {
      try {
        const res = await P.live(location.href), doc = res.ok && P.parse(await res.text());
        if (doc) {
          P.icons(doc);
          parts().forEach((old) => {
            const now = doc.getElementById(old.id);
            if (!now || now.isEqualNode(old) || old.contains(document.activeElement)) return;
            if (!old.matches("[role=status]")) { P.adopt(old, now); return; }
            if (!now.hasAttribute("data-poll")) old.removeAttribute("data-poll");
            old.className = now.className;
            old.replaceChildren(...[...now.childNodes].map((n) => document.adoptNode(n)));
          });
        }
      } catch { /* the next question may get an answer */ }
    }
    if (parts().length) setTimeout(ask, 3000);
  };
  setTimeout(ask, 3000);
});
