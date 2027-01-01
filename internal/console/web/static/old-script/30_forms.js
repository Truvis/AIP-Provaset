/* The form of a report. What the server answers to "Update with my changes" comes by itself when somebody has changed
   something: the preview, and the parts that depend on the type. A part that has the focus stays as it is. The last button
   says what it does: data-label-plan and data-label-now are its texts for the two choices of the field "when". */
P.ready(() => P.$$("form[data-preview]").forEach((form) => {
  const last = P.$$("[data-label-plan]", form), when = P.$$("[name=when]", form);
  const say = () => { const on = when.find((x) => x.checked); if (on) last.forEach((b) => { b.textContent = on.value === "plan" ? b.dataset.labelPlan : b.dataset.labelNow; }); };
  when.forEach((x) => x.addEventListener("change", say));
  let wait = 0, turn = 0;
  const ask = async () => {
    const mine = ++turn, body = new URLSearchParams(new FormData(form));
    body.set("do", "preview");
    try {
      const res = await fetch(form.action, { method: "POST", credentials: "same-origin", cache: "no-store", body });
      if (!res.ok || res.redirected) return;
      const doc = P.parse(await res.text());
      if (mine !== turn) return; // something was changed since
      P.icons(doc);
      P.$$("[data-preview-part]", form).forEach((old) => {
        const now = doc.getElementById(old.id);
        if (!now || old === document.activeElement || old.contains(document.activeElement)) return;
        if (old.matches("input")) old.value = now.getAttribute("value") || "";
        else if (!now.isEqualNode(old)) old.replaceWith(document.adoptNode(now));
      });
    } catch { /* the button still works */ }
  };
  form.addEventListener("input", () => { clearTimeout(wait); wait = setTimeout(ask, 500); });
}));

/* "9 of 12 questions answered", and the way to the next open one. */
P.ready(() => {
  const bar = P.$("[data-answers]");
  if (!bar) return;
  const asks = P.$$(".qa"), out = P.$("[data-count]", bar), next = P.$("[data-next]", bar);
  const refresh = () => {
    const open = asks.filter((a) => !P.$("input[type=radio]:checked", a)), no = asks.filter((a) => P.$("input[value=no]:checked", a)).length;
    asks.forEach((a) => a.classList.toggle("open", open.includes(a)));
    out.textContent = `${asks.length - open.length} of ${asks.length} questions answered` + (no ? `, ${no} with no` : "");
    next.hidden = !open.length;
    if (open.length) next.href = "#" + open[0].id;
    // The bar, and the list of the sections beside the page.
    P.$("[data-done]", bar)?.setAttribute("width", `${asks.length ? 100 * (asks.length - open.length) / asks.length : 0}%`);
    P.$$("[data-part-of]", bar.parentElement).forEach((e) => {
      const all = asks.filter((a) => a.closest(`#${e.dataset.partOf}`)), left = all.filter((a) => open.includes(a)).length;
      e.textContent = `${all.length - left} of ${all.length}`; e.classList.toggle("late", left > 0);
    });
  };
  asks.forEach((a) => a.addEventListener("change", refresh));
  next.addEventListener("click", (ev) => {
    const a = P.$(next.getAttribute("href"));
    if (!a) return;
    ev.preventDefault(); a.scrollIntoView({ block: "center" }); P.$("input[type=radio]", a).focus({ preventScroll: true });
  });
  refresh();
});

/* What somebody types into a form with data-keep stays in this tab while it is not sent. The value of data-keep names the
   form. When a page without a person comes next, the session has ended, and the text is held for the same person. On any
   other page the form was sent or left, and the text is taken out. Passwords, codes, tokens and keys are never held: a
   field with such a type or name is left out, and so is one with data-secret. */
P.ready(() => {
  const PRE = "provaset.form.", HOUR = 3600e3, who = document.body.dataset.user;
  const tab = {
    names: () => { try { return Object.keys(sessionStorage).filter((k) => k.startsWith(PRE)); } catch { return []; } },
    get: (k) => { try { return JSON.parse(sessionStorage.getItem(k)); } catch { return null; } },
    set: (k, v) => { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch { /* full, or switched off */ } },
    forget: (k) => { try { sessionStorage.removeItem(k); } catch { /* switched off */ } },
  };
  P.$$("[data-forget]").forEach((b) => b.addEventListener("click", () => tab.names().forEach(tab.forget)));
  if (!who) { tab.names().forEach((k) => { const v = tab.get(k); if (v) tab.set(k, { ...v, held: true }); }); return; }
  tab.names().forEach((k) => { const v = tab.get(k); if (!v || !v.held || v.user !== who || Date.now() - v.at > HOUR) tab.forget(k); });
  const may = (el) => el.name && !el.disabled && !("secret" in el.dataset) && !/^(password|file|hidden|submit|button|reset|image)$/.test(el.type) && !/pass|code|token|secret|key/i.test(el.name);
  const box = (el) => el.type === "checkbox" || el.type === "radio";
  P.$$("form[data-keep]").forEach((form) => {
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
    fields().forEach((el) => { const v = held.fields[el.name] || []; if (box(el)) el.checked = v.includes(el.value); else if (v.length) el.value = v[0]; });
    save();
    const around = form.closest("details");
    if (around) around.open = true;
    const say = document.createElement("p"), text = document.createElement("span"), undo = document.createElement("button");
    say.className = "note fact"; say.setAttribute("role", "status");
    text.textContent = "What you had typed before the session ended is back. Nothing was sent. ";
    undo.type = "button"; undo.className = "btn s text"; undo.textContent = "Take it out again";
    undo.addEventListener("click", () => { form.reset(); if (seen) seen.value = fresh; tab.forget(key); say.remove(); });
    text.append(undo); say.append(text); form.prepend(say);
  });
});
