// Compares a page of the running console with its page of the design. Both
// become an outline: one line per element that carries a class or text, in
// the order of the page. What differs between a static page and a running one
// is levelled first: addresses, ids, hidden fields, forms around a button.
"use strict";

function outline() {
  const lines = [];
  const skip = "script,style,template,input[type=hidden],datalist,.sample";
  const drop = new Set(["name", "main", "host", "t-l", "t-d"]);
  const visit = (el) => {
    if (el.matches(skip)) return;
    let tag = el.tagName.toLowerCase();
    if (tag === "svg" || tag === "colgroup") { if (tag === "svg") lines.push(tag + "." + (el.getAttribute("class") || "")); return; }
    const classes = [...el.classList].filter((c) => !drop.has(c)).sort().join(".");
    let text = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join(" ").replace(/\s+/g, " ").trim();
    // A button in a form and a link that looks like one do the same for a reader.
    if (el.classList.contains("btn") || el.classList.contains("act")) tag = "btn";
    const plain = ["form", "span", "wbr", "b", "br", "tbody", "thead"].includes(tag) && !classes && !text;
    if (!plain && (classes || text || /^(h\d|section|table|tr|th|td|input|select|textarea|fieldset)$/.test(tag))) lines.push(`${tag}${classes ? "." + classes : ""}${text ? " " + text : ""}`);
    if (tag === "select") return;
    [...el.children].forEach(visit);
  };
  visit(document.querySelector("main"));
  return lines;
}

/* The longest common part, line by line. */
function diff(a, b) {
  const n = a.length, m = b.length;
  const L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { i++; j++; }
    else if (j >= m || (i < n && L[i + 1][j] >= L[i][j + 1])) out.push("- " + a[i++]);
    else out.push("+ " + b[j++]);
  }
  return out;
}

/* Lines that differ. only: "all" compares the text too, "form" compares tags
   and classes alone. */
function compare(design, live, only = "all") {
  const form = (l) => l.split(" ")[0];
  const [a, b] = only === "form" ? [design.map(form), live.map(form)] : [design, live];
  // How much is there is counted without the order: a list that is sorted in
  // another way has the same parts. The lines keep the order.
  const left = new Map();
  b.forEach((l) => left.set(l, (left.get(l) || 0) + 1));
  const same = a.filter((l) => { const n = left.get(l) || 0; if (n) left.set(l, n - 1); return n; }).length;
  return { lines: diff(a, b), same, of: a.length };
}

module.exports = { outline, compare };
