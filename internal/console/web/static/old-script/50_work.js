/* "Make 3 tasks": the button counts the boxes that are ticked. data-make has the word for one and for many. */
P.ready(() => P.$$("[data-make]").forEach((out) => {
  const form = out.closest("form"), button = out.closest("button"), [one, many] = out.dataset.make.split("|");
  const show = () => { const n = P.$$("input[data-item]:checked", form).length; out.textContent = `Make ${P.count(n, one, many)}`; button.disabled = !n; };
  form.addEventListener("change", (ev) => {
    if (ev.target.matches("[data-all]")) P.$$("input[data-item]", form).forEach((x) => { x.checked = ev.target.checked; });
    show();
  });
  show();
}));
