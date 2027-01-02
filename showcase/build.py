#!/usr/bin/env python3
"""Makes index.html from parts/ and the PNG files in pictures/.

    python3 build.py [--pictures DIR] [--out FILE] [--quality 80]

parts/page.html   the page with {{places}}
parts/words.json  the words about the screens and the part of each picture that is shown, the roles, the numbers,
                  and what is there and what is not ("state", "made")
parts/style.css, parts/page.js, parts/icons.svg (icons of the console), parts/fonts/
pictures/         NAME-WIDTH-THEME.png, twice as many pixels as WIDTH says. shots.js takes them
demo/             what the demo of the console needs, so that its samples say what is true (sample.patch, read.json)

New pictures, with a copy of the repository of the branch that joins everything in DIR:

    patch -d DIR/internal/console -p1 < demo/sample.patch
    cp demo/read.json DIR/internal/console/demo/sample/
    (cd DIR && go build -o demo-for-pictures ./internal/tools/consoledemo) && DIR/demo-for-pictures -port 8293 &
    NODE_PATH=$(npm root -g) node shots.js pictures http://localhost:8293 [dashboard,list]
    python3 build.py

The last word of shots.js takes only the pictures whose names begin so. A cut is [x, y, width] in pixels of the console:
the first one for a wide page, the second one for a narrow one. Then look at "made" and "state" in parts/words.json.
"""
import argparse, base64, html, io, json, re, sys
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
ANSWERS = ["s0", "s1", "s2", "s3", "s4"]
FULL = '<symbol id="full" viewBox="0 0 16 16"><path d="M9.500 2.500h4v4M13.500 2.500l-4.500 4.500M6.500 13.500h-4v-4M2.500 13.500l4.500-4.500"/></symbol>'


def main() -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--pictures", type=Path, default=HERE / "pictures")
    a.add_argument("--out", type=Path, default=HERE / "index.html")
    a.add_argument("--quality", type=int, default=80)
    o = a.parse_args()
    parts = HERE / "parts"
    words = json.loads((parts / "words.json").read_text())
    all_icons = (parts / "icons.svg").read_text()
    used: set[str] = set()
    names = dict(words["alone"])
    cuts = dict(words["cuts"])
    lead = words["lead"]
    for x in [lead, *(c for g in words["screens"] for c in g["cards"])]:
        key, name, cut, small = (x["key"], x["name"], x["cut"], x["phone"]) if isinstance(x, dict) else (x[0], x[1], x[4], x[5])
        names[key], cuts[key] = name, [cut, small]
    for g in words["screens"]:
        names |= dict(g["also"])
    done: set[str] = set()

    def icon(name: str) -> str:
        used.add(name)
        return f'<svg class="i" aria-hidden="true"><use href="#{name}"/></svg>'

    def picture(key: str, chip: bool = False) -> str:
        if key in done:
            sys.exit(f"{key} stands twice")
        done.add(key)
        file = o.pictures / f"{key}.png"
        if not file.is_file():
            sys.exit(f"{file} is missing. shots.js makes it")
        im, out = Image.open(file).convert("RGB"), io.BytesIO()
        im.save(out, "WEBP", quality=o.quality, method=6)
        width = int(key.split("-")[-2])
        high, alt, style, kind = round(im.height * width / im.width), html.escape(names[key]), "", "pic"
        if key in cuts:
            (x, y, w), (sx, sy, sw) = cuts[key]
            style, kind = f' style="--pw:{width};--ph:{high};--dx:{x};--dy:{y};--dw:{w};--sx:{sx};--sy:{sy};--sw:{sw}"', "pic cut"
        tail = alt if chip else '<svg class="i" aria-hidden="true"><use href="#full"/></svg>'
        return (f'<button class="{kind}" type="button" data-w="{width}"{style} aria-label="Whole page: {alt}"><img alt="{alt}" width="{width}" height="{high}" '
                f'src="data:image/webp;base64,{base64.b64encode(out.getvalue()).decode()}">{tail}</button>')

    def screens() -> str:
        out = [f'<div class="first"><figure>{picture(lead["key"])}</figure><div class="side"><div><h3>{lead["name"]}</h3><p>{lead["text"]}</p></div>{picture(lead["beside"])}</div></div>']
        for g in words["screens"]:
            cards = "".join(f'<figure class="{size}">{picture(k)}<figcaption><b>{n}:</b> {t}</figcaption></figure>' for k, n, t, size, *_ in g["cards"])
            also = f'<div class="also"><span>Also</span>{"".join(picture(k, True) for k, _ in g["also"])}</div>' if g["also"] else ""
            out.append(f'<div class="grp" id="{g["id"]}"><h3>{g["name"]}</h3><p>{g["line"]}</p><div class="cards">{cards}</div>{also}</div>')
        return "\n".join(out)

    def bars() -> str:
        out = []
        for name, line, n in words["bars"]:
            total = sum(n)
            cells = "".join(f'<i class="{c}" style="width:{v * 100 / total:.3f}%"><em>{v}</em></i>' for c, v in zip(ANSWERS, n) if v)
            label = ", ".join(f"{w} {v}" for w, v in zip(["Yes", "Not checked", "Only if", "Protected", "Not in use"], n))
            out.append(f'<div><div class="lab"><b>{name}</b><span>{line}</span></div><div class="stack5" role="img" aria-label="{label}, of {total}">{cells}</div></div>')
        return "".join(out)

    def roles() -> str:
        cell = lambda v: f'<td><span class="ok" role="img" aria-label="yes">{icon("i-check")}</span></td>' if v == 1 else "<td></td>" if v == 0 else f'<td><span class="own">{v}</span></td>'
        return "".join(f'<tr><th scope="row">{r[0]}</th>{"".join(map(cell, r[1:]))}</tr>' for r in words["roles"])

    def beat(work: str, rest: str, times: str) -> str:
        return f'<i style="flex:{work}"></i><u style="flex:{rest}"></u>' * int(times)

    page = (parts / "page.html").read_text()
    page = page.replace("{{style}}", (parts / "style.css").read_text()).replace("{{script}}", (parts / "page.js").read_text())
    page = page.replace("{{state}}", words["state"]).replace("{{made}}", words["made"])
    page = page.replace("{{numbers}}", "".join(f"<li><b>{b}</b><span>{t}</span><small>{s}</small></li>" for b, t, s in words["numbers"]))
    for name, make in {"screens": screens, "bars": bars, "roles": roles}.items():
        page = page.replace("{{" + name + "}}", make())
    page = re.sub(r"\{\{font:([\w.-]+)\}\}", lambda m: "data:font/woff2;base64," + base64.b64encode((parts / "fonts" / m[1]).read_bytes()).decode(), page)
    page = re.sub(r"\{\{pic:([\w-]+)\}\}", lambda m: picture(m[1]), page)
    page = re.sub(r"\{\{i:([\w-]+)\}\}", lambda m: icon(m[1]), page)
    page = re.sub(r"\{\{beat:(\d+),(\d+),(\d+)\}\}", lambda m: beat(*m.groups()), page)
    symbols = "".join(re.search(rf'<symbol id="{n}".*?</symbol>', all_icons, re.S)[0] for n in sorted(used)).replace('class="in"', 'class="in2"')
    page = page.replace("{{icons}}", f'<svg width="0" height="0" style="position:absolute" aria-hidden="true">{symbols}{FULL}</svg>')
    left = re.findall(r"\{\{[^}]*\}\}", re.sub(r"base64,[\w+/=]+", "", page))
    if left:
        sys.exit(f"places without a part: {left}")
    if "\u2014" in page or "\u2013" in page:
        sys.exit("there is a long dash in the page")
    for f in sorted({p.stem for p in o.pictures.glob("*.png")} - done):
        print("not used:", f)
    o.out.write_text(page)
    print(o.out, f"{len(page) / 1e6:.1f} MB, {len(done)} pictures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
