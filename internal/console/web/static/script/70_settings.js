/* Settings and the own account. Every form of them works without this. */
PV.ready(() => {
  const { R, $, $$, live } = PV;

  /* The pages about the look show a choice at once. In the own account it is stored at once too, the button of the settings
     stores it for everybody. */
  $$('form[data-look-form]').forEach(f => f.addEventListener('change', e => {
    const i = e.target.closest('[data-look]'); if (!i) return;
    const kind = i.dataset.look, value = i.dataset.shows || i.value;
    if (kind === 'density' && i.value !== 'compact') delete R.dataset.density; else R.dataset[kind] = value;
    if (f.getAttribute('action') === '/account/appearance') live(f.action, { method: 'POST', body: new URLSearchParams({ [i.name]: i.value }) }).then(a => PV.say(a.ok ? 'Saved' : 'This was not saved', !a.ok)).catch(() => PV.say('This was not saved', true));
  }));

  /* How many questions of a review are answered, before the form is sent. */
  const asks = $$('.ask-q'), out = $('[data-answered]');
  if (out && asks.length) asks.forEach(a => a.addEventListener('change', () => { const n = asks.filter(x => $('input[type=radio]:checked', x)).length; out.textContent = n; $('.ctl progress').value = n; }));

  /* The screen on a wall asks for itself each minute. When the console does not answer, the screen says so: old numbers would
     look like those of now. */
  if (!$('[data-wall]')) return;
  let since = '';
  setInterval(async () => {
    const here = $('[data-wall]');
    try {
      const a = await live(here.dataset.wall); if (a.status !== 200 && a.status !== 401) throw new Error(a.status);
      const doc = new DOMParser().parseFromString(await a.text(), 'text/html'), next = $('[data-wall]', doc); if (!next) throw new Error('no screen');
      PV.icons(doc); here.replaceWith(document.importNode(next, true)); since = '';
    } catch {
      const lost = $('[data-wall-lost]', here); since = since || new Date().toISOString().slice(11, 16);
      if (lost) { lost.textContent = lost.dataset.wallLost + ', since ' + since + ' UTC'; lost.hidden = false; }
    }
  }, 60000);
});
