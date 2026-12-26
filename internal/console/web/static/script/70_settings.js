/* The pages about the look show a choice at once. The button stores it. */
P.ready(() => P.$$("form[data-try]").forEach((form) => form.addEventListener("change", (ev) => {
  const i = ev.target.closest("[data-set]");
  if (!i) return;
  if (i.value === "system" || i.value === "comfortable") delete P.root.dataset[i.dataset.set]; else P.root.dataset[i.dataset.set] = i.value;
})));

/* The screen on a wall asks for itself each minute. When the console does not answer, the screen says so: old numbers
   would look like those of now. */
P.ready(() => {
  const wall = P.$("[data-wall]");
  if (!wall) return;
  let since = "";
  const ask = async () => {
    const here = P.$("[data-wall]");
    try {
      const a = await P.live(here.dataset.wall);
      if (a.status !== 200 && a.status !== 401) throw new Error(a.status);
      const doc = P.parse(await a.text()), next = doc.querySelector("[data-wall]");
      if (!next) throw new Error("no screen");
      P.icons(doc); here.replaceWith(document.importNode(next, true)); since = "";
    } catch {
      const lost = P.$("[data-wall-lost]", here);
      since = since || new Date().toISOString().slice(11, 16);
      if (lost) { lost.textContent = lost.dataset.wallLost + ", since " + since + " UTC"; lost.hidden = false; }
    }
  };
  setInterval(ask, 60000);
});
