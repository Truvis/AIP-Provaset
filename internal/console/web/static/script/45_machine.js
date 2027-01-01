/* The list of machines: the bar below it says how many are chosen. Without a script the buttons are there all the time. */
PV.ready(() => {
  const { $, $$ } = PV, bar = $('[data-pickbar]'); if (!bar) return;
  const all = $('[data-pick-all]'), boxes = $$('[data-pick]'), n = $('[data-pick-n]', bar);
  const said = () => { const k = boxes.filter(b => b.checked).length; n.textContent = k + (k === 1 ? ' machine' : ' machines'); if (all) { all.checked = k === boxes.length; all.indeterminate = k > 0 && k < boxes.length; } };
  boxes.forEach(b => b.addEventListener('change', said));
  all?.addEventListener('change', () => { boxes.forEach(b => { b.checked = all.checked; }); said(); });
  $('[data-pick-no]', bar)?.addEventListener('click', () => { boxes.forEach(b => { b.checked = false; }); said(); });
  addEventListener('pageshow', said); /* the way back keeps what was ticked */
  said();
});
