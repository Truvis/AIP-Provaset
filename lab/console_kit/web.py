"""The pages of the console for inside.sh, used the way a browser without JavaScript does.

    python3 web.py get <address>                              opens a page
    python3 web.py send <page> <action> [name=value ...]      fills the form of the page that
                                                              leads to <action>, and sends it

BASE names the console, CA its certificate, JAR the file with the session and
BODY the file for the answer. Prints the status and the address it leads to. A
field that no form of the page has is an error, so a page that was changed
does not go unnoticed here. A value of the form @FILE is read from a file.
"""
from __future__ import annotations

import html.parser
import http.cookiejar
import os
import pathlib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ["BASE"]


class Forms(html.parser.HTMLParser):
    """Every form with the values that a browser would send as they are."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self.area = self.choice = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "names": set(), "values": []})
        form, name = (self.forms or [None])[-1], a.get("name")
        if tag == "option" and self.choice:  # the marked one, and the first as long as none is
            if "selected" in a or self.choice[1] is None:
                self.choice[1] = a.get("value", "")
        if form is None or tag not in ("input", "textarea", "select", "button"):
            return
        if tag == "button" and a.get("formaction"):
            form.setdefault("others", set()).add(a["formaction"])
        if not name:
            return
        form["names"].add(name)
        kind = a.get("type", "text")
        if tag == "textarea":
            self.area = name
        elif tag == "select":
            self.choice = [name, None]
        elif tag == "input" and kind not in ("submit", "button", "file") and (kind not in ("checkbox", "radio") or "checked" in a):
            form["values"].append((name, a.get("value") or ("on" if kind == "checkbox" else "")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "textarea":
            self.area = None
        if tag == "select" and self.choice:
            if self.choice[1] is not None:
                self.forms[-1]["values"].append(tuple(self.choice))
            self.choice = None

    def handle_data(self, data: str) -> None:
        if self.area:
            self.forms[-1]["values"].append((self.area, data))


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args) -> None:  # the caller looks where it leads
        return None


def main(command: str, page: str, *more: str) -> None:
    jar = http.cookiejar.MozillaCookieJar(os.environ["JAR"])
    if pathlib.Path(jar.filename).exists():
        jar.load(ignore_discard=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Stay, urllib.request.HTTPCookieProcessor(jar),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=os.environ["CA"])))

    def ask(path: str, data: bytes | None = None) -> tuple[int, str, bytes]:
        headers = {"Accept": "text/html", "Origin": BASE, "Referer": BASE + page} if data is not None else {"Accept": "text/html"}
        try:
            answer = opener.open(urllib.request.Request(BASE + path, data, headers), timeout=120)
        except urllib.error.HTTPError as e:
            answer = e
        return answer.status, answer.headers.get("Location") or "", answer.read()

    status, leads, body = ask(page)
    if command == "send":
        action, fill = more[0], dict(x.split("=", 1) for x in more[1:])
        found = Forms()
        found.feed(body.decode())
        fits = [f for f in found.forms if (f["action"] == action or action in f.get("others", ())) and f["names"] >= set(fill)]
        if not fits:
            sys.exit(f"{page} (status {status}) has no form for {action} with {sorted(fill)}: {[(f['action'], sorted(f['names'])) for f in found.forms]}")
        values = [v for v in fits[0]["values"] if v[0] not in fill]
        values += [(k, pathlib.Path(v[1:]).read_text() if v.startswith("@") else v) for k, v in fill.items()]
        status, leads, body = ask(action, urllib.parse.urlencode(values).encode())
    jar.save(ignore_discard=True)
    os.chmod(jar.filename, 0o600)
    pathlib.Path(os.environ["BODY"]).write_bytes(body)
    print(status, leads.removeprefix(BASE))


main(*sys.argv[1:])
