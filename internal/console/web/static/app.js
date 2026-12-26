/* Provaset console. Every page works without this file. It adds: the theme
   switch, copy buttons, folding, the count of a selection, the read-out of a
   chart, the finding beside the list, the progress of a scan, the count of
   answers in a review, text that survives the end of a session, and the keys
   "/", "[" and "]".
   No library, no inline code, no eval, no request to another host. It reads
   data attributes and nothing else: docs/CONSOLE_API.md section 6.7. */
(() => {
  "use strict";
  const root = document.documentElement;
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const store = {
    get: (k, d) => { try { return localStorage.getItem(k) || d; } catch { return d; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private window */ } },
  };
  // A question that the page asks by itself. The header says so, and the
  // session does not live longer for it.
  const live = (url) => fetch(url, { credentials: "same-origin", cache: "no-store", headers: { "Provaset-Live": "1" } });
  const count = (n, one, many) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

  // The script stands in the head, so that the theme is there before the first paint.
  const paint = (v) => { if (v === "light" || v === "dark") root.dataset.theme = v; else delete root.dataset.theme; };
  paint(store.get("theme", "system"));
  root.classList.add("js");

  function theme() {
    const picks = $$("[data-theme-pick]");
    const mark = () => picks.forEach((p) => { p.checked = p.value === store.get("theme", "system"); });
    const set = (v) => { store.set("theme", v); paint(v); mark(); };
    picks.forEach((p) => p.addEventListener("change", () => set(p.value)));
    $$("[data-theme-next]").forEach((b) => b.addEventListener("click", () => {
      const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
      set(dark ? "light" : "dark");
    }));
    mark();
  }

  function copy(scope) {
    $$("[data-copy]", scope).forEach((b) => b.addEventListener("click", async () => {
      const code = b.parentElement.querySelector("code");
      const label = b.querySelector("span");
      const was = label.textContent;
      try { await navigator.clipboard.writeText(code.textContent); label.textContent = "Copied"; }
      catch { const r = document.createRange(); r.selectNodeContents(code); const s = getSelection(); s.removeAllRanges(); s.addRange(r); label.textContent = "Selected"; }
      setTimeout(() => { label.textContent = was; }, 1600);
    }));
  }

  /* A part of the page that came later gets what the page had from the start. */
  function adopt(old, now) {
    const part = document.adoptNode(now);
    copy(part); fold(part); select(part);
    old.replaceWith(part);
  }

  /* A group that the server sent open folds here. One that it sent closed is a
     link, and the server answers with the group open. */
  function fold(scope) {
    $$("button.fold", scope).forEach((b) => {
      b.hidden = false;
      b.addEventListener("click", () => {
        const open = b.getAttribute("aria-expanded") === "true";
        b.setAttribute("aria-expanded", String(!open));
        $$("tr:not(.grp)", b.closest("tbody")).forEach((r) => { r.hidden = open; });
      });
    });
  }

  /* In a narrow window the filters start closed. Their head says how many are set. */
  function filters() {
    if (!matchMedia("(max-width: 860px)").matches) return;
    $$("details.filterbox").forEach((d) => { d.open = false; });
  }

  /* Selection. A box stands for one item, or for data-n items when it is a
     closed group. data-machines lists the machines, so that they are counted once. */
  function select(scope) {
    $$("[data-select]", scope).forEach((form) => {
      const bar = form.querySelector(".bulk");
      if (!bar) return;
      const out = bar.querySelector("[data-count]");
      const rows = $$("input[data-item]", form);
      const groups = $$("input[data-group]", form);
      const all = form.querySelector("input[data-all]");
      const [one, many] = [form.dataset.one, form.dataset.many];
      const tri = (box, list) => { const n = list.filter((r) => r.checked).length; box.checked = n > 0 && n === list.length; box.indeterminate = n > 0 && n < list.length; };
      const inGroup = (g) => $$("input[data-item]", g.closest("tbody"));
      const refresh = () => {
        const on = rows.filter((r) => r.checked);
        rows.forEach((r) => r.closest("tr").setAttribute("aria-selected", String(r.checked)));
        groups.forEach((g) => tri(g, inGroup(g)));
        if (all) tri(all, rows);
        // A machine with two tags stands in two groups and counts once.
        const once = new Map(on.map((r) => [r.name + "=" + r.value, r]));
        const n = [...once.values()].reduce((s, r) => s + Number(r.dataset.n || 1), 0);
        const names = new Set(on.flatMap((r) => (r.dataset.machines || "").split(" ").filter(Boolean)));
        // A closed group does not know its machines, so none are counted then.
        const known = names.size && on.every((r) => r.dataset.machines);
        out.textContent = count(n, one, many) + (known ? ` on ${count(names.size, "machine", "machines")}` : "") + " selected";
        if (on.length) delete bar.dataset.empty; else bar.dataset.empty = "";
      };
      // The other boxes of the same thing follow.
      const follow = (list) => { const to = new Map(list.map((r) => [r.name + "=" + r.value, r.checked])); rows.forEach((r) => { const c = to.get(r.name + "=" + r.value); if (c !== undefined) r.checked = c; }); };
      groups.forEach((g) => g.addEventListener("change", () => { const list = inGroup(g); list.forEach((r) => { r.checked = g.checked; }); follow(list); refresh(); }));
      if (all) all.addEventListener("change", () => { rows.forEach((r) => { r.checked = all.checked; }); refresh(); });
      rows.forEach((r) => r.addEventListener("change", () => { follow([r]); refresh(); }));
      const clear = form.querySelector("[data-clear]");
      if (clear) clear.addEventListener("click", () => { rows.forEach((r) => { r.checked = false; }); refresh(); });
      refresh();
    });
  }

  /* One read-out for both plots of the trend. The numbers come from the table
     under the chart, so chart, table and read-out cannot disagree. */
  function trend() {
    $$(".trend").forEach((box) => {
      const table = document.getElementById(box.dataset.table);
      if (!table) return;
      const data = $$("tbody tr", table).map((r) => [...r.children].map((c) => c.textContent));
      const lines = $$(".cross", box);
      const tip = document.createElement("div");
      tip.className = "tip"; tip.hidden = true; tip.setAttribute("aria-hidden", "true");
      box.append(tip);
      const show = (i, plot) => {
        const pc = (i / (data.length - 1)) * 100;
        lines.forEach((l) => { l.setAttribute("x1", pc + "%"); l.setAttribute("x2", pc + "%"); l.style.visibility = "visible"; });
        const [day, exposed, checked, total] = data[i];
        const line = (strong, text) => { const p = document.createElement("div"); const b = document.createElement("b"); b.textContent = strong; p.append(b, text ? " " + text : ""); return p; };
        const h = document.createElement("div"); h.textContent = day;
        tip.replaceChildren(h, line(exposed, "exposed"), line(`${checked} of ${total}`, "machines checked"));
        tip.hidden = false;
        const pr = plot.getBoundingClientRect(), br = box.getBoundingClientRect();
        const x = pr.left - br.left + (pr.width * pc) / 100;
        tip.style.left = Math.max(0, Math.min(x + 12 + tip.offsetWidth > br.width ? x - 12 - tip.offsetWidth : x + 12, br.width - tip.offsetWidth)) + "px";
        tip.style.top = "34px";
      };
      const hide = () => { tip.hidden = true; lines.forEach((l) => { l.style.visibility = "hidden"; }); };
      let at = data.length - 1;
      $$(".plot", box).forEach((plot) => {
        plot.addEventListener("pointermove", (ev) => {
          const r = plot.getBoundingClientRect();
          at = Math.max(0, Math.min(data.length - 1, Math.round(((ev.clientX - r.left) / r.width) * (data.length - 1))));
          show(at, plot);
        });
        plot.addEventListener("pointerleave", hide);
        if (plot.tabIndex !== 0) return;
        plot.addEventListener("focus", () => show(at, plot));
        plot.addEventListener("blur", hide);
        plot.addEventListener("keydown", (ev) => {
          const step = { ArrowLeft: -1, ArrowRight: 1 }[ev.key];
          if (!step) return;
          ev.preventDefault(); at = Math.max(0, Math.min(data.length - 1, at + step)); show(at, plot);
        });
      });
    });
  }

  /* The panel. Without a script the link loads the page with ?open=. With one,
     the page of the finding, data-full, is fetched and its parts [data-part]
     are put into the panel: title, verdict with fix and chain, work. */
  function panel() {
    const box = document.querySelector("[data-panel]");
    if (!box) return;
    const wide = matchMedia("(min-width: 1280px)");
    $$("a[data-open]").forEach((a) => a.addEventListener("click", async (ev) => {
      if (!wide.matches || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button) return;
      ev.preventDefault();
      const full = new URL(a.dataset.full || a.href, location.href).href;
      try {
        const res = await fetch(full, { credentials: "same-origin" });
        if (!res.ok) throw new Error(String(res.status));
        const parts = $$("[data-part]", new DOMParser().parseFromString(await res.text(), "text/html"));
        if (!parts.length) throw new Error("no part");
        parts.forEach((part) => {
          // addresses in the fetched page are relative to that page
          $$("a[href]", part).forEach((l) => { l.setAttribute("href", new URL(l.getAttribute("href"), full).href); });
          $$("h1", part).forEach((h) => { const t = document.createElement("h2"); t.className = "t"; t.append(...h.childNodes); h.replaceWith(t); });
        });
        box.querySelector("[data-panel-body]").replaceChildren(...parts.map((part) => document.adoptNode(part)));
        box.querySelector("[data-panel-full]").href = full;
        const again = box.querySelector("[data-panel-check]");
        if (again) again.action = new URL(full).pathname + "/check";
        copy(box);
        $$("tr.here").forEach((r) => r.classList.remove("here"));
        $$("a[data-open][aria-current]").forEach((l) => l.removeAttribute("aria-current"));
        a.closest("tr").classList.add("here");
        a.setAttribute("aria-current", "true");
        box.scrollTop = 0;
        history.replaceState(null, "", a.href);
      } catch { location.assign(a.href); }
    }));
  }

  /* The page asks a small JSON address every 2 seconds. Numbers, marks and the
     rows of the machines that are being checked change in place. What is
     true only while it runs, [data-while], is hidden at the end. The other
     sections, [data-refresh], are taken from the page itself, at most every
     6 seconds and never while the focus is in them. */
  function progress() {
    const box = document.querySelector("[data-progress]");
    if (!box) return;
    const MARK = { x: "x", v: "xv", u: "u", k: "ok", n: "n", r: "run", w: "wait" };
    const marks = box.querySelector(".ticks");
    const say = box.querySelector("[data-say]");
    const body = box.querySelector('[data-rows="run"]');
    const row = box.querySelector('template[data-row="run"]');
    let misses = 0, last = null, refreshed = Date.now(), quarter = null;

    const put = (key, n) => $$(`[data-live="${key}"]`, box).forEach((x) => { const t = n.toLocaleString("en"); if (x.textContent !== t) x.textContent = t; });
    const notice = (name) => {
      if (box.querySelector(`.flash[data-notice="${name}"]`)) return;
      $$(".flash[data-notice]", box).forEach((f) => f.remove());
      const t = box.querySelector(`template[data-notice="${name}"]`);
      if (t) { const f = t.content.firstElementChild.cloneNode(true); f.dataset.notice = name; box.prepend(f); }
    };
    const rows = (targets) => {
      const keep = new Set();
      targets.filter((t) => t.state === "running").forEach((t) => {
        let tr = $$("tr[data-target]", body).find((r) => r.dataset.target === t.id);
        if (!tr) {
          tr = row.content.firstElementChild.cloneNode(true);
          tr.dataset.target = t.id;
          tr.querySelector('[data-f="name"]').textContent = t.name;
          tr.querySelector('[data-f="link"]').href = box.dataset.machines + encodeURIComponent(t.id);
          body.append(tr);
        }
        keep.add(tr);
        tr.querySelector('[data-f="step"]').textContent = t.phase;
        tr.querySelector('[data-f="n"]').textContent = t.step;
        tr.querySelector('[data-f="since"]').textContent = t.since;
        $$(".stp rect", tr).forEach((r, i) => r.setAttribute("class", i + 1 < t.step ? "on" : i + 1 === t.step ? "now" : ""));
      });
      $$("tr", body).forEach((tr) => { if (!keep.has(tr)) tr.remove(); });
    };
    const refresh = async () => {
      refreshed = Date.now();
      const res = await live(location.href);
      if (!res.ok) return;
      const doc = new DOMParser().parseFromString(await res.text(), "text/html");
      $$("[data-refresh]", box).forEach((old) => {
        const now = doc.getElementById(old.id);
        if (now && !old.contains(document.activeElement)) adopt(old, now);
      });
    };
    const draw = (p) => {
      put("done", p.done); put("failed", p.failed);
      Object.entries(p.counts).forEach(([k, n]) => put(k, n));
      [...p.marks].forEach((m, i) => { const t = marks.children[i]; if (t && t.className !== MARK[m]) { t.className = MARK[m]; t.removeAttribute("title"); } });
      rows(p.targets);
      const q = Math.floor((p.done / p.total) * 4);
      if (quarter !== null && q > quarter) say.textContent = `${p.done} of ${p.total} machines are done, ${p.failed} could not be checked.`;
      quarter = q;
    };
    const ask = async () => {
      if (!document.hidden) {
        try {
          const res = await live(box.dataset.progress);
          if (res.status === 401) { notice("signed-out"); return; }
          if (!res.ok) throw new Error(String(res.status));
          const p = await res.json();
          if (misses) { misses = 0; $$(".flash[data-notice]", box).forEach((f) => f.remove()); }
          draw(p);
          if (p.state !== "running" && p.state !== "queued") { await refresh(); $$("[data-while]").forEach((x) => { x.hidden = true; }); notice("ended"); return; }
          if (last !== null && last !== p.done && Date.now() - refreshed > 6000) { last = p.done; await refresh(); }
          if (last === null) last = p.done;
        } catch { misses += 1; if (misses === 3) notice("lost"); }
      }
      setTimeout(ask, misses ? 10000 : 2000);
    };
    setTimeout(ask, 2000);
  }

  /* "9 of 12 questions answered", and the way to the next open one. */
  function answers() {
    const bar = document.querySelector("[data-answers]");
    if (!bar) return;
    const asks = $$(".ask"), out = bar.querySelector("[data-count]"), next = bar.querySelector("[data-next]");
    const refresh = () => {
      const open = asks.filter((a) => !a.querySelector("input[type=radio]:checked"));
      const no = asks.filter((a) => a.querySelector("input[value=no]:checked")).length;
      out.textContent = `${asks.length - open.length} of ${asks.length} questions answered` + (no ? `, ${no} with no` : "");
      next.hidden = !open.length;
      if (open.length) next.href = "#" + open[0].id;
    };
    asks.forEach((a) => a.addEventListener("change", refresh));
    next.addEventListener("click", (ev) => {
      const a = document.querySelector(next.getAttribute("href"));
      if (!a) return;
      ev.preventDefault(); a.scrollIntoView({ block: "center" }); a.querySelector("input[type=radio]").focus({ preventScroll: true });
    });
    refresh();
  }

  /* Short work: an access check, a search for machines, a report, one finding
     that is checked again. The page is asked for its own parts [data-poll]
     every 3 seconds, until the server sends them without the attribute. A live
     region keeps its place and gets new content, so that a reader says it. */
  function poll() {
    const parts = () => $$("[data-poll][id]");
    if (!parts().length) return;
    const ask = async () => {
      if (!document.hidden) {
        try {
          const res = await live(location.href);
          const doc = res.ok && new DOMParser().parseFromString(await res.text(), "text/html");
          if (doc) parts().forEach((old) => {
            const now = doc.getElementById(old.id);
            if (!now || now.isEqualNode(old) || old.contains(document.activeElement)) return;
            if (!old.matches("[role=status]")) { adopt(old, now); return; }
            if (!now.hasAttribute("data-poll")) old.removeAttribute("data-poll");
            old.replaceChildren(...[...now.childNodes].map((n) => document.adoptNode(n)));
          });
        } catch { /* the next question may get an answer */ }
      }
      if (parts().length) setTimeout(ask, 3000);
    };
    setTimeout(ask, 3000);
  }

  /* The form of a report. What the server answers to "Update with my changes"
     comes by itself when somebody has changed something: the preview, and the
     parts that depend on the type. A part that has the focus stays as it is.
     The last button says what it does: data-label-plan and data-label-now are
     its texts for the two choices of the field "when". */
  function compose() {
    $$("form[data-preview]").forEach((form) => {
      const last = $$("[data-label-plan]", form), when = $$("[name=when]", form);
      const say = () => { const on = when.find((x) => x.checked); if (on) last.forEach((b) => { b.textContent = on.value === "plan" ? b.dataset.labelPlan : b.dataset.labelNow; }); };
      when.forEach((x) => x.addEventListener("change", say));
      let wait = 0, turn = 0;
      const ask = async () => {
        const mine = ++turn, body = new URLSearchParams(new FormData(form));
        body.set("do", "preview");
        try {
          const res = await fetch(form.action, { method: "POST", credentials: "same-origin", cache: "no-store", body });
          if (!res.ok || res.redirected) return;
          const doc = new DOMParser().parseFromString(await res.text(), "text/html");
          if (mine !== turn) return; // something was changed since
          $$("[data-preview-part]", form).forEach((old) => {
            const now = doc.getElementById(old.id);
            if (!now || old === document.activeElement || old.contains(document.activeElement)) return;
            if (old.matches("input")) old.value = now.getAttribute("value") || "";
            else if (!now.isEqualNode(old)) old.replaceWith(document.adoptNode(now));
          });
        } catch { /* the button still works */ }
      };
      form.addEventListener("input", () => { clearTimeout(wait); wait = setTimeout(ask, 500); });
    });
  }

  /* What somebody types into a form with data-keep stays in this tab while it
     is not sent. The value of data-keep names the form. When a page without a
     person comes next, the session has ended, and the text is held for the
     same person. On any other page the form was sent or left, and the text is
     taken out. Passwords, codes, tokens and keys are never held: a field with
     such a type or name is left out, and so is one with data-secret. */
  function keep() {
    const PRE = "provaset.form.", HOUR = 3600e3, who = document.body.dataset.user;
    const tab = {
      names: () => { try { return Object.keys(sessionStorage).filter((k) => k.startsWith(PRE)); } catch { return []; } },
      get: (k) => { try { return JSON.parse(sessionStorage.getItem(k)); } catch { return null; } },
      set: (k, v) => { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch { /* full, or switched off */ } },
      forget: (k) => { try { sessionStorage.removeItem(k); } catch { /* switched off */ } },
    };
    $$("[data-forget]").forEach((b) => b.addEventListener("click", () => tab.names().forEach(tab.forget)));
    if (!who) { tab.names().forEach((k) => { const v = tab.get(k); if (v) tab.set(k, { ...v, held: true }); }); return; }
    tab.names().forEach((k) => { const v = tab.get(k); if (!v || !v.held || v.user !== who || Date.now() - v.at > HOUR) tab.forget(k); });
    const may = (el) => el.name && !el.disabled && !("secret" in el.dataset) && !/^(password|file|hidden|submit|button|reset|image)$/.test(el.type) && !/pass|code|token|secret|key/i.test(el.name);
    const box = (el) => el.type === "checkbox" || el.type === "radio";
    $$("form[data-keep]").forEach((form) => {
      const key = PRE + form.dataset.keep, fields = () => [...form.elements].filter(may), held = tab.get(key);
      const seen = form.elements.namedItem("seen"), fresh = seen && seen.value;
      const save = () => {
        const v = {};
        fields().forEach((el) => { if (!box(el) || el.checked) (v[el.name] ||= []).push(el.value); });
        tab.set(key, { user: who, at: Date.now(), fields: v, seen: seen ? seen.value : "" });
      };
      form.addEventListener("input", save);
      form.addEventListener("change", save);
      if (!held) return;
      // What the text was typed over. The server then sees what somebody else changed.
      if (seen && held.seen) seen.value = held.seen;
      fields().forEach((el) => {
        const v = held.fields[el.name] || [];
        if (box(el)) el.checked = v.includes(el.value); else if (v.length) el.value = v[0];
      });
      save();
      const around = form.closest("details");
      if (around) around.open = true;
      const say = document.createElement("p"), text = document.createElement("span"), undo = document.createElement("button");
      say.className = "note fact"; say.setAttribute("role", "status");
      text.textContent = "What you had typed before the session ended is back. Nothing was sent. ";
      undo.type = "button"; undo.className = "act"; undo.textContent = "Take it out again";
      undo.addEventListener("click", () => { form.reset(); if (seen) seen.value = fresh; tab.forget(key); say.remove(); });
      text.append(undo); say.append(text); form.prepend(say);
    });
  }

  /* After a form that was refused the reader stands on the summary of what is wrong. */
  function refused() { const f = document.querySelector("[data-focus]"); if (f) f.focus(); }

  /* Single keys can be switched off in the account menu (WCAG 2.1.4). */
  function keys() {
    const box = document.querySelector("[data-keys]");
    if (box) { box.checked = store.get("keys", "on") === "on"; box.addEventListener("change", () => store.set("keys", box.checked ? "on" : "off")); }
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") $$("details.menu[open]").forEach((d) => { d.open = false; d.querySelector("summary").focus(); });
      if (ev.ctrlKey || ev.metaKey || ev.altKey || store.get("keys", "on") !== "on") return;
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
      if (ev.key === "/") { const f = document.getElementById("find"); if (f && f.offsetParent) { ev.preventDefault(); f.focus(); } }
      const to = { "[": "prev", "]": "next" }[ev.key];
      const link = to && document.querySelector(`a[rel="${to}"]`);
      if (link) link.click();
    });
    document.addEventListener("click", (ev) => { $$("details.menu[open]").forEach((d) => { if (!d.contains(ev.target)) d.open = false; }); });
  }

  document.addEventListener("DOMContentLoaded", () => { theme(); copy(document); fold(document); filters(); select(document); trend(); panel(); progress(); poll(); compose(); answers(); keep(); refused(); keys(); });
})();
