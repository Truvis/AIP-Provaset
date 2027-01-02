"""Settings as the text of a configuration file, for the lab and for the page that a person reads.

One small writer per format. A format without a writer raises MaterialError,
so the states that need text are listed as not run and never guessed.
"""

from __future__ import annotations

import json
from typing import Any

from .material import MaterialError

Line = tuple[str, "str | None", "list[str] | None"]

# program of the fact instances, or format of a file fact, to a writer
STYLE = {"sshd": "space", "ssh": "space", "cups-browsed": "space", "httpd": "space", "squid": "space", "redis-server": "space", "redis": "space", "space": "space",
         "postfix": "equals", "miniserv": "tight", "equals": "tight", "smbd": "ini", "nmbd": "ini", "winbindd": "ini", "samba": "ini",
         "grafana": "ini", "airflow": "ini", "nginx": "nginx", "mongod": "tree", "docker": "json"}


def style(reader: str) -> str:
    if reader not in STYLE:
        raise MaterialError(f"no writer for the format of {reader}")
    return STYLE[reader]


def quote(value: str) -> str:
    """A word of nginx: quoted when it has a character that ends a word."""
    return "'" + value + "'" if any(ch in value for ch in " ;{}\"'") or not value else value


def line(reader: str, key: str, value: str, args: list[str] | None = None) -> str:
    """One setting as one line, without the section it stands in."""
    kind = style(reader)
    name = key.rsplit("/", 1)[-1]
    if reader == "httpd" and key.startswith("module/"):
        return f"LoadModule {name} /usr/lib/apache2/modules/mod_{name.removesuffix('_module')}.so" if value == "on" else ""
    if kind == "space":
        return f"{name} {value}".rstrip()
    if kind == "equals" or kind == "ini":
        return f"{name} = {value}".rstrip()
    if kind == "tight":
        return f"{name}={value}"
    if kind == "nginx":
        return f"{name} {' '.join(quote(a) for a in (args or [value]))};"
    raise MaterialError(f"{reader} has no lines")


def text(reader: str, lines: list[Line]) -> str:
    """A whole file with these lines and nothing else that matters."""
    kind = style(reader)
    lines = [entry for entry in lines if entry[1] is not None]
    if kind == "ini":
        sections: dict[str, list[str]] = {}
        for key, value, args in lines:
            sections.setdefault(key.split("/", 1)[0] if "/" in key else "", []).append(line(reader, key, str(value), args))
        return "".join((f"[{name}]\n" if name else "") + "".join(f"\t{entry}\n" for entry in body) for name, body in sections.items())
    if kind == "nginx":
        body = "".join(f"      {line(reader, *entry)}\n" for entry in lines)  # type: ignore[arg-type]
        return "events {}\nhttp {\n  server {\n    listen 127.0.0.1:8080;\n    location /lab/ {\n" + body + "      return 204;\n    }\n  }\n}\n"
    if kind in ("tree", "json"):
        tree: dict[str, Any] = {}
        for key, value, _ in lines:
            node = tree
            *path, last = key.replace("/", ".").split(".")
            for part in path:
                node = node.setdefault(part, {})
            node[last] = {"on": True, "yes": True, "off": False, "no": False}.get(str(value).lower(), value)
        if kind == "json":
            return json.dumps(tree, indent=2) + "\n"
        return _yaml(tree, 0)
    return "".join(line(reader, *entry) + "\n" for entry in lines)  # type: ignore[arg-type]


def _yaml(tree: dict[str, Any], depth: int) -> str:
    out = ""
    for key, value in tree.items():
        if isinstance(value, dict):
            out += f"{'  ' * depth}{key}:\n{_yaml(value, depth + 1)}"
        else:
            out += f"{'  ' * depth}{key}: {json.dumps(value)}\n"
    return out
