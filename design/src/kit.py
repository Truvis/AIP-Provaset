"""Parts for the pages with forms, lists, tabs, logs and time lines. As in
parts.py one function is one partial."""
from parts import *
slug = lambda s: re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
att_ = lambda **k: "".join(f" {a.rstrip('_').replace('_', '-')}" + ("" if v is True else f'="{e(v)}"') for a, v in k.items() if v not in (False, None, ""))
NONE = '<span class="q">None</span>'
def once(w, name):
    """A page whose content does not depend on the size of the estate is drawn once, with 500 machines."""
    return name if w.key == "500" else f"../500/{name}"

# ---------- place in the console ----------
def crumbs(*items, pos="", prev="", next_=""):
    """The way back. items: (text, address), the last one without an address. pos, prev, next_: place in the list the reader came from."""
    o = f'{ic("next")}'.join(f'<a href="{h}">{t}</a>' if h else f"<span>{t}</span>" for t, h in items); arrow = lambda h, r, i, l: f'<a href="{h}" rel="{r}" aria-label="{l}">{ic(i)}</a>' if h else f"<span>{ic(i)}</span>"
    pn = f'<span>{pos}</span><span class="pn">{arrow(prev, "prev", "prev", "The one before")}{arrow(next_, "next", "next", "The next one")}</span>' if pos else ""
    return f'<nav class="crumb" aria-label="Position">{o}{pn}</nav>'
def tabs(items, label):
    """Parts of one thing, each with an address. items: (text, address, icon, now, number, tone)."""
    return f'<nav class="tabs" aria-label="{label}">' + "".join(f'<a href="{h}"{" aria-current=" + Q + "page" + Q if on else ""}>{ic(i) if i else ""}{t}{f"<span class={Q}n{" " + tone if tone else ""}{Q}>{n}</span>" if n else ""}</a>' for t, h, i, on, n, tone in items) + "</nav>"
def steps(items, now, label="Steps"):
    """The steps of a form with several pages. items: (title, line below it, address)."""
    li = ""
    for i, (t, s, h) in enumerate(items):
        c = "was" if i < now else "is" if i == now else ""; k = ic("check") if i < now else str(i + 1); li += f'<li class="{c}"{" aria-current=" + Q + "step" + Q if c == "is" else ""}><span class="no">{k}</span><div>{f"<a href={Q}{h}{Q}>{t}</a>" if c == "was" and h else f"<b>{t}</b>"}<small>{s}</small></div></li>'
    return f'<ol class="steps" aria-label="{label}">{li}</ol>'

# ---------- forms ----------
def field(i, label, value="", hint="", err="", kind="text", cls="", **more):
    """Label, error, field, hint. The error says what to do."""
    d = " ".join(x for x in (f"{i}-err" if err else "", f"{i}-hint" if hint else "") if x)
    return f'<div class="f"><label for="{i}">{label}</label>{f"<span class={Q}err{Q} id={Q}{i}-err{Q}>{ic("alert")}<span>{err}</span></span>" if err else ""}<input class="{"in " + cls if kind != "file" else "file"}" id="{i}" name="{i}" type="{kind}"{att_(value=value, aria_invalid="true" if err else "", aria_describedby=d, **more)}>{f"<span class={Q}hint{Q} id={Q}{i}-hint{Q}>{hint}</span>" if hint else ""}</div>'
def area(i, label, value="", hint="", err="", cls="", rows_=3, **more):
    d = " ".join(x for x in (f"{i}-err" if err else "", f"{i}-hint" if hint else "") if x)
    return f'<div class="f"><label for="{i}">{label}</label>{f"<span class={Q}err{Q} id={Q}{i}-err{Q}>{ic("alert")}<span>{err}</span></span>" if err else ""}<textarea id="{i}" name="{i}" rows="{rows_}"{f" class={Q}{cls}{Q}" if cls else ""}{att_(aria_invalid="true" if err else "", aria_describedby=d, **more)}>{e(value)}</textarea>{f"<span class={Q}hint{Q} id={Q}{i}-hint{Q}>{hint}</span>" if hint else ""}</div>'
def options(os_, cur=""): return "".join(f"<option{' selected' if o == cur else ''}>{e(o)}</option>" for o in os_)
def select(i, label, os_, cur="", hint=""): return f'<div class="f"><label for="{i}">{label}</label><select id="{i}" name="{i}"{f" aria-describedby={Q}{i}-hint{Q}" if hint else ""}>{options(os_, cur)}</select>{f"<span class={Q}hint{Q} id={Q}{i}-hint{Q}>{hint}</span>" if hint else ""}</div>'
def choice(name, value, title, text="", on=False, end="", inner="", kind="radio"):
    """One of several ways, with a line that says what it does. inner: fields that belong to it."""
    return f'<div class="way"><label><input class="{"radio" if kind == "radio" else "box"}" type="{kind}" name="{name}" value="{value}"{" checked" if on else ""}><span><b>{title}</b>{f"<small>{text}</small>" if text else ""}</span>{f"<span class={Q}e{Q}>{end}</span>" if end else ""}</label>{f"<div class={Q}inner{Q}>{inner}</div>" if inner else ""}</div>'
tick = lambda name, title, text="", on=False, end="", value="1", inner="": choice(name, value, title, text, on, end, inner, "checkbox")
def opts(legend, *items, cls="", hide=False): return f'<fieldset class="ways{" " + cls if cls else ""}"><legend{" class=" + Q + "sr" + Q if hide else ""}>{legend}</legend>{"".join(items)}</fieldset>'
def pills(name, legend, items, cur, kind="radio", hide=False):
    """A short choice in one line. In a form, so with radio buttons or boxes."""
    cur = cur if isinstance(cur, (list, tuple)) else [cur]
    return f'<fieldset class="f"><legend{" class=" + Q + "sr" + Q if hide else ""}>{legend}</legend><div class="seg s">' + "".join(f'<label><input type="{kind}" name="{name}" value="{e(slug(x))}"{" checked" if x in cur else ""}>{x}</label>' for x in items) + "</div></fieldset>"
def part(title, text, body, id=""): return f'<section class="fsec"{f" id={Q}{id}{Q}" if id else ""}><header><h2>{title}</h2>{f"<p>{text}</p>" if text else ""}</header><div class="fields">{body}</div></section>'
def two(*x): return f'<div class="f2">{"".join(x)}</div>'
def form(action, body, buttons="", cls="", note_=""):
    """In the console method="post". Here the button leads to the next page or to the note on what happens."""
    return f'<form class="form{" " + cls if cls else ""}" action="{action}">{body}{f"<div class={Q}go{Q}>{buttons}{f"<p class={Q}q sm{Q}>{note_}</p>" if note_ else ""}</div>" if buttons else ""}</form>'
def send(t, cls="main", icon="", **more): return f'<button class="btn {cls}" type="submit"{att_(**more)}>{ic(icon) if icon else ""}{t}</button>'
def undo(t, *points):
    """What a change does, and how it is taken back. Beside a form."""
    return panel(t, "question", '<ul class="dots">' + "".join(f"<li>{p}</li>" for p in points) + "</ul>")
dots = lambda *xs: '<ul class="dots">' + "".join(f"<li>{x}</li>" for x in xs) + "</ul>"
def page_form(main, side="", cls="right"): return f'<div class="with-side {cls}"><div class="fmain">{main}</div><aside class="aside" aria-label="What it does">{side}</aside></div>'

# ---------- lists ----------
def fbar(action, search, sels, more=(), sr="Filters", shown=""):
    """The filters of a list. sels: (name, label, choices, chosen). In a small window they fold."""
    one = lambda n, l, os_, cur="": f'<label>{l}<select class="auto" name="{n}">{options(os_, cur)}</select></label>'
    box = f'<label class="sr" for="q-list">{search}</label><input class="in" id="q-list" type="search" name="q" placeholder="{search}"{att_(value=shown)}>' if search else ""
    rest = f'<details class="menu"><summary class="btn s">{ic("filter")}More filters</summary><div class="pop wide sels">{"".join(one(*x) for x in more)}</div></details>' if more else ""
    return f'<form class="fbar" action="{action}" aria-label="{sr}">{box}{"".join(one(*x) for x in sels)}{rest}<button class="btn s" type="submit">Apply</button></form>'
def tokens(items, clear): return f'<div class="toks">{"".join(f"<a class={Q}tok{Q} href={Q}{clear}{Q}>{x}{ic("close", label="Remove")}</a>" for x in items)}<a class="sm" href="{clear}">Clear all</a></div>'
def export_menu(n, what_, kinds=("CSV", "XLSX", "JSON")): return f'<details class="menu"><summary class="btn s">{ic("download")}Export</summary><div class="pop"><p>{pl(n, what_) if isinstance(what_, str) else num(n) + " " + (what_[0] if n == 1 else what_[1])}, as filtered. No limit, one line each.</p>{"".join(f"<a href={Q}actions.html#export{Q}>{ic("file")}{k}</a>" for k in kinds)}</div></details>'
def columns_menu(cols):
    """cols: (name, shown)."""
    return f'<details class="menu"><summary class="btn s">{ic("list")}Columns</summary><form class="pop wide" action="actions.html#columns"><fieldset><legend>Show</legend><div class="colpick">{"".join(f"<label><input class={Q}box{Q} type={Q}checkbox{Q} name={Q}col{Q} value={Q}{slug(c)}{Q}{" checked" if on else ""}>{c}</label>" for c, on in cols)}</div></fieldset><button class="btn s main" type="submit">Show these</button></form></details>'
def listbar(count, order="", *right): return f'<div class="gbar"><p class="cnt">{count}{f" <span>{order}</span>" if order else ""}</p>{"".join(right)}</div>'
def pick(name, value, label): return f'<label class="pick"><input class="box" type="checkbox" name="{name}" value="{e(value)}" data-item="{e(label)}" aria-label="Select {e(label)}"></label>'
def pick_table(head_, body, cls="", all_="Select all on this page"):
    """A table whose rows can be selected. body: (box, cell, cell ...). The second cell names the row."""
    th = f'<th class="pk"><label class="pick js-only"><input class="box" type="checkbox" data-all aria-label="{all_}"></label><span class="sr no-script">Select</span></th>' + "".join(f'<th scope="col"{f" class={Q}{c}{Q}" if c else ""}>{n or "<span class=" + Q + "sr" + Q + ">Action</span>"}</th>' for n, c in head_)
    def cell(x, i):
        t, c = x if isinstance(x, tuple) else (x, head_[i][1]); lab = re.sub("<[^>]+>", "", head_[i][0])
        return f'<th scope="row" class="n{" " + c if c else ""}">{t}</th>' if i == 0 else f'<td{f" class={Q}{c}{Q}" if c else ""}{f" data-l={Q}{e(lab)}{Q}" if lab else ""}>{t}</td>'
    return f'<table class="stack sel {cls}"><thead><tr>{th}</tr></thead><tbody>' + "".join(f'<tr><td class="pk">{r[0]}</td>{"".join(cell(x, i) for i, x in enumerate(r[1:]))}</tr>' for r in body) + "</tbody></table>"
def bulk(noun, *buttons):
    """Actions for a selection. Without a script it is always there. noun: "machine|machines"."""
    return f'<div class="bulk" role="region" aria-label="Actions for the selection" data-noun="{noun}"><span data-count aria-live="polite">With the selected {noun.split("|")[1]}</span><div class="acts">{"".join(buttons)}</div></div>'
def go(t, href, cls="s", icon=""): return f'<button class="btn {cls}" type="submit" formaction="{href}">{ic(icon) if icon else ""}{t}</button>'
def pager(a, b, n, href, noun="", next_=True): return f'<nav class="pager" aria-label="Pages of the list"><span class="q">{f"{num(a)} to {num(b)} of {num(n)}" if n > 1 else "1"}{" " + (noun if n != 1 else noun.removesuffix("s")) if noun else ""}</span>' + (f'<a class="btn s" href="{href}" rel="next">Next{ic("next")}</a>' if next_ and b < n else '<span class="q">End of the list</span>') + "</nav>"
def empty(title, text, *buttons, icon=""): return f'<section class="p"><div class="empty">{f"<span class={Q}ic big1{Q}>{ic(icon)}</span>" if icon else ""}<h2>{title}</h2>{"".join(f"<p>{x}</p>" for x in ([text] if isinstance(text, str) else text))}{f"<div class={Q}acts{Q}>{"".join(buttons)}</div>" if buttons else ""}</div></section>'

# ---------- progress, fingerprints, time ----------
def working(text, done, of, small="", stop="", live="", tone=""):
    """Work that takes a while. The server says how far it is, the script asks again every two seconds, and without it a link does."""
    return f'<section class="work-on{" " + tone if tone else ""}" role="status"{att_(data_live=live)}><p class="t">{text}</p>{bar([("d", done, "Done"), ("t", of - done, "To do")], "", "Progress")}<div class="row"><span class="q">{small}</span><div class="acts">{f"<a class={Q}btn s{Q} href={Q}{live}{Q}>{ic("again")}Show the current state</a>" if live else ""}{stop}</div></div></section>'
def prints(*items):
    """Fingerprints under each other, in blocks of four, so that a person can compare them. items: (name, line below, value, tone)."""
    blk = lambda v: "".join(f"<span>{e(v[i:i + 4])}</span>" for i in range(0, len(v), 4))
    return '<dl class="prints">' + "".join(f'<div class="{tone}"><dt>{a}<small>{s}</small></dt><dd><span class="kind">SHA256:</span>{blk(v)}</dd></div>' for a, s, v, tone in items) + "</dl>"
def when_list(items, cls=""):
    """A time line of events. items: (time, icon, tone, title, line below, end)."""
    return f'<ol class="tline{" " + cls if cls else ""}">' + "".join(f'<li><time>{t}</time><span class="ic {tone}">{ic(i)}</span><div><p class="t">{a}</p>{f"<small>{b}</small>" if b else ""}</div>{f"<div class={Q}e{Q}>{x}</div>" if x else ""}</li>' for t, i, tone, a, b, x in items) + "</ol>"
def nights(items, cls=""):
    """The last scans of one machine, one mark for each. items: (kind, words)."""
    return f'<div class="nights {cls}" role="img" aria-label="{e(", ".join(f"{pl(n, "scan")}: {t.lower()}" for t, n in Counter(NIGHT[k] for k, _ in items).items()))}">' + "".join(f'<i class="n-{k}" data-tip="{e(t)}|{NIGHT[k]}"></i>' for k, t in items) + "</div>"
NIGHT = {"ok": "Read as before", "less": "Read less well", "no": "Not checked", "skip": "No scan"}
def side_nav(title, groups, cur):
    """The list of pages of a large area, for the settings. It folds in a small window."""
    return f'<details class="filterbox"><summary>{ic("list")}{title}: {cur}</summary><nav class="facets" aria-label="{title}">' + "".join(f'<section><h2>{g}</h2><ul>' + "".join(f'<li><a href="{h}"{" aria-current=" + Q + "page" + Q if t == cur else ""}>{ic(i)}<span>{t}</span></a></li>' for t, h, i in items) + "</ul></section>" for g, items in groups) + "</nav></details>"
def shot(title, text): return note(text, "eye", "fact")
