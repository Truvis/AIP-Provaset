/* The log of a machine that is being scanned. Who reads it can hold it still. */
P.ready(() => {
  const b = P.$("[data-stop-following]");
  if (b) b.addEventListener("click", () => { P.$$("[data-poll]").forEach((x) => x.removeAttribute("data-poll")); b.replaceWith("It stands still."); });
});
