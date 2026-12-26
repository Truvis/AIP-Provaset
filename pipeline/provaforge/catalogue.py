"""The closed fact catalogue, as the pipeline sees it.

The scanner's rules live in schema/facts.schema.json (the fact_request
definition). This module reads them from that file and uses them to check
what a model drafted before anything is assembled:

- every "requires" entry is validated against the schema definition, which
  carries the fact names, the parameter rules, the path allowlist and the
  deny list;
- every expression is tokenised and checked: only catalogue variables and
  helpers, nothing that carries a version, parameterised facts indexed by a
  string literal, and every fact that is read has a matching "requires" entry.

The scanner's own lint (provaset lint) type-checks the CEL later. The checks
here are deliberately stricter and simpler, so that a hostile or confused
draft is rejected before it reaches a file.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import schemas
from .util import PipelineError, sha256_hex


class CatalogueDriftError(PipelineError):
    """The schema's catalogue and the pipeline's prompt no longer describe the same facts."""


# Facts whose CEL variable is indexed by the request parameter.
PARAM_FIELD = {
    "unit": "name",
    "proc": "name",
    "product": "name",
    "kv": "path",
    "file": "path",
    "sysctl": "key",
}
KV_FORMATS = ("space", "equals")
# Facts with no parameter.
PLAIN_FACTS = ("listeners", "sshd", "nginx")
# Facts of the scanner that a model draft is not offered: the prompt does not
# describe them, so a draft that uses one is refused. Detections that need them
# are written the way docs/COVERAGE.md section 4 describes, and the scanner's
# lint checks them. To offer one, describe it in CATALOGUE_PROMPT, move it to a
# table above, teach expression_problems its fields and raise PROMPT_VERSION.
NOT_OFFERED = ("kernel", "kmod", "ini", "directives", "httpd", "xmlconf", "php", "jsonconf", "yamlconf", "instances")
# Variables that are always collected and need no request.
ALWAYS_VARIABLES = ("os", "pkg")
# Helper functions of the scanner's CEL environment and the fact each one reads.
HELPER_FACT = {"listening": "listeners", "nginx_has": "nginx"}
# Present in the scanner, but not allowed in a model draft: version ranges
# never come from a model (SPEC section 1). A plain string comparison of a
# version is as much version logic as vercmp() is, and a wrong one: "1.9" is
# above "1.18" as text. So a draft cannot read a version at all.
FORBIDDEN_FUNCTIONS = ("vercmp",)
FORBIDDEN_MEMBERS = {
    "version": "a version", "source_version": "a version", "version_id": "the release of the operating system",
    "pretty_name": "the release of the operating system",
}
# The product fact has nothing but a version. It exists for version rows.
FORBIDDEN_FACTS = ("product",)
# Files that state the release of the distribution.
_RELEASE_FILE_RE = re.compile(r"^/etc/([A-Za-z0-9_.-]*release|debian_version|issue(\.net)?|system-release-cpe)$")
# CEL built-ins a draft may call as plain functions.
PLAIN_FUNCTIONS = ("size", "has", "int", "string")
# Names allowed after a dot: fields of the fact shapes, string methods, list macros.
MEMBER_NAMES = frozenset(
    {
        # unit, proc, file, nginx
        "enabled", "active", "running", "exists", "mode", "size", "modules", "directives",
        # nginx directive
        "name", "args", "context",
        # listener
        "proto", "address", "port", "process",
        # os
        "id", "family",
        # string methods
        "startsWith", "endsWith", "contains", "matches",
        # list macros
        "all", "exists_one",
    }
)
MACROS = frozenset({"exists", "all", "exists_one"})
KEYWORDS = frozenset({"true", "false", "null", "in"})


@dataclass(frozen=True)
class Catalogue:
    """Enumerations read from schema/facts.schema.json."""

    fact_names: tuple[str, ...]
    kv_formats: tuple[str, ...]
    products: tuple[str, ...]
    schema_dir: Path
    schema_sha256: str

    def request_errors(self, request: dict[str, Any]) -> list[str]:
        """Check one requires entry against the schema's fact_request definition."""
        return schemas.schema_errors(schemas.FACT_REQUEST_REF, request, self.schema_dir)

    def valid_unknown_path(self, path: str) -> bool:
        return schemas.is_valid(schemas.UNKNOWN_PATH_REF, path, self.schema_dir)


@lru_cache(maxsize=4)
def _load(schema_dir: str) -> Catalogue:
    path = Path(schema_dir) / "facts.schema.json"
    raw = path.read_bytes()
    document = json.loads(raw.decode("utf-8"))
    try:
        request = document["$defs"]["fact_request"]["properties"]
        fact_names = tuple(request["fact"]["enum"])
        # The schema has one list for the formats of every fact that reads a file.
        kv_formats = tuple(name for name in KV_FORMATS if name in request["format"]["enum"])
        products = tuple(document["$defs"]["product_name"]["enum"])
    except (KeyError, TypeError) as exc:
        raise PipelineError(f"{path} does not have the expected fact_request definition: {exc}") from exc
    catalogue = Catalogue(
        fact_names=fact_names,
        kv_formats=kv_formats,
        products=products,
        schema_dir=Path(schema_dir),
        schema_sha256=sha256_hex(raw),
    )
    check_known_facts(catalogue)
    return catalogue


def load_catalogue(schema_dir: Path | None = None) -> Catalogue:
    return _load(str(schema_dir or schemas.find_schema_dir()))


def check_known_facts(catalogue: Catalogue) -> None:
    """Fail when the schema lists a fact this module and the prompt do not know.

    A new fact needs a line in the prompt's catalogue text and an entry in the
    tables above, or a place in NOT_OFFERED. Until then the pipeline refuses to run, because a model
    that is not told about a fact cannot use it correctly and a check that
    does not know a fact cannot verify its use.
    """
    known = set(PARAM_FIELD) | set(PLAIN_FACTS) | set(NOT_OFFERED)
    listed = set(catalogue.fact_names)
    if set(catalogue.kv_formats) != set(KV_FORMATS):
        raise CatalogueDriftError(f"schema/facts.schema.json has the formats {sorted(catalogue.kv_formats)} for kv, provaforge/catalogue.py has {sorted(KV_FORMATS)}")
    if listed != known:
        extra = sorted(listed - known)
        missing = sorted(known - listed)
        raise CatalogueDriftError(
            "schema/facts.schema.json and provaforge/catalogue.py disagree on the fact catalogue: "
            f"only in the schema {extra}, only in provaforge {missing}. "
            "Update catalogue.py and the prompt, and raise PROMPT_VERSION."
        )


def request_id(request: dict[str, Any]) -> str:
    """Stable identifier of a fact request: "listeners", "unit:ssh.service", "kv:/etc/x.conf"."""
    fact = str(request.get("fact", ""))
    field_name = PARAM_FIELD.get(fact)
    if field_name is None:
        return fact
    return f"{fact}:{request.get(field_name) or ''}"


def clean_request(request: dict[str, Any]) -> dict[str, Any]:
    """Drop null and empty parameters and keep the schema's key order."""
    out: dict[str, Any] = {}
    for key in ("fact", "name", "path", "format", "key"):
        value = request.get(key)
        if value is not None and value != "":
            out[key] = value
    return out


def draft_request_errors(request: dict[str, Any]) -> list[str]:
    """Why a request that the scanner would accept may not appear in a draft."""
    fact = request.get("fact")
    if fact in NOT_OFFERED:
        return [f"the fact {fact} is not offered to drafts yet"]
    if fact in FORBIDDEN_FACTS:
        return [f"{fact} carries a version, and version logic comes from feeds"]
    if fact in ("kv", "file") and _RELEASE_FILE_RE.match(str(request.get("path", ""))):
        return [f"{request['path']} states the release of the system, and version logic comes from feeds"]
    return []


# --- expressions -------------------------------------------------------------

_TOKEN_RE = re.compile(
    r"""
      (?P<ws>\s+)
    | (?P<str>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')
    | (?P<num>[0-9]+(?:\.[0-9]+)?)
    | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<op>&&|\|\||==|!=|<=|>=|[!<>()\[\].,?:+\-*/%])
    """,
    re.VERBOSE,
)

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}


@dataclass(frozen=True)
class Token:
    kind: str  # str, num, id, op
    text: str  # for str: the unescaped value


class ExpressionError(ValueError):
    pass


def _unescape(body: str) -> str:
    out = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            index += 1
            nxt = body[index] if index < len(body) else ""
            if nxt not in _ESCAPES:
                raise ExpressionError(f"unsupported escape \\{nxt} in a string literal")
            out.append(_ESCAPES[nxt])
        else:
            out.append(char)
        index += 1
    return "".join(out)


def tokenize(expr: str) -> list[Token]:
    """Split a CEL expression into tokens. Raises ExpressionError on anything unexpected."""
    tokens: list[Token] = []
    position = 0
    while position < len(expr):
        match = _TOKEN_RE.match(expr, position)
        if match is None:
            raise ExpressionError(f"unexpected character {expr[position]!r} at offset {position}")
        position = match.end()
        kind = match.lastgroup or ""
        if kind == "ws":
            continue
        text = match.group(kind)
        if kind == "str":
            text = _unescape(text[1:-1])
        tokens.append(Token(kind, text))
    return tokens


def normalize_expr(expr: str) -> str:
    """A canonical spelling used to compare two drafts.

    Whitespace outside string literals is removed and every string literal is
    written with double quotes. Two expressions with the same normal form
    are the same token sequence.
    """
    parts = []
    for token in tokenize(expr):
        if token.kind == "str":
            parts.append(json.dumps(token.text, ensure_ascii=False))
        elif token.kind == "id" and token.text == "in":
            parts.append(" in ")
        else:
            parts.append(token.text)
    return "".join(parts)


def expression_problems(expr: str, requires_ids: set[str]) -> tuple[list[str], set[str]]:
    """Check one drafted expression.

    Returns (problems, facts read). The facts are request identifiers such as
    "unit:ssh.service". problems is empty when the expression passes.
    """
    problems: list[str] = []
    refs: set[str] = set()
    if not expr.strip():
        return ["expression is empty"], refs
    if len(expr) > 2000:
        return ["expression is longer than 2000 characters"], refs
    try:
        tokens = tokenize(expr)
    except ExpressionError as exc:
        return [str(exc)], refs

    depth = 0
    for token in tokens:
        if token.kind == "op" and token.text in "([":
            depth += 1
        elif token.kind == "op" and token.text in ")]":
            depth -= 1
            if depth < 0:
                problems.append("unbalanced brackets")
                break
    if depth > 0:
        problems.append("unbalanced brackets")

    bound: set[str] = set()
    for index, token in enumerate(tokens):
        if (
            token.kind == "id"
            and token.text in MACROS
            and index >= 1
            and tokens[index - 1].text == "."
            and index + 3 < len(tokens)
            and tokens[index + 1].text == "("
            and tokens[index + 2].kind == "id"
            and tokens[index + 3].text == ","
        ):
            bound.add(tokens[index + 2].text)

    for index, token in enumerate(tokens):
        if token.kind != "id":
            continue
        name = token.text
        previous = tokens[index - 1] if index > 0 else None
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if previous is not None and previous.kind == "op" and previous.text == ".":
            if name in FORBIDDEN_MEMBERS:
                problems.append(f".{name} is {FORBIDDEN_MEMBERS[name]} and is not allowed in a drafted expression: version logic comes from feeds")
            elif name not in MEMBER_NAMES and name not in MACROS:
                problems.append(f"unknown field or method .{name}")
            continue
        if name in KEYWORDS:
            continue
        if following is not None and following.kind == "op" and following.text == "(":
            if name in FORBIDDEN_FUNCTIONS:
                problems.append(f"{name}() is not allowed in a drafted expression: version logic comes from feeds")
            elif name in HELPER_FACT:
                refs.add(HELPER_FACT[name])
            elif name not in PLAIN_FUNCTIONS:
                problems.append(f"unknown function {name}()")
            continue
        if name in bound:
            continue
        if name == "pkg":
            # Only "is this package installed". Every field of a package
            # either is a version or tells one build from another.
            if not (
                previous is not None and previous.kind == "id" and previous.text == "in"
                and index >= 2 and tokens[index - 2].kind == "str"
                and (following is None or following.text not in (".", "["))
            ):
                problems.append('pkg may only be used as "name" in pkg')
            continue
        if name in ALWAYS_VARIABLES:
            if following is None or following.text != ".":
                problems.append(f"{name} must be followed by a field, for example {name}.id")
            continue
        if name in FORBIDDEN_FACTS:
            problems.append(f"{name} is not allowed in a drafted expression: version logic comes from feeds")
            continue
        if name in PLAIN_FACTS:
            refs.add(name)
            if name == "nginx" and (following is None or following.text != "."):
                problems.append("nginx must be followed by a field, for example nginx.directives")
            continue
        if name in PARAM_FIELD:
            literal = tokens[index + 2] if index + 2 < len(tokens) else None
            closing = tokens[index + 3] if index + 3 < len(tokens) else None
            if (
                following is not None
                and following.text == "["
                and literal is not None
                and literal.kind == "str"
                and closing is not None
                and closing.text == "]"
            ):
                refs.add(f"{name}:{literal.text}")
            else:
                problems.append(f"{name} must be indexed with a string literal, for example {name}[\"...\"]")
            continue
        problems.append(f"unknown identifier {name}")

    for ref in sorted(refs):
        if ref not in requires_ids:
            problems.append(f"expression reads {ref} but requires has no matching entry")
    return problems, refs


# --- text for the prompt ----------------------------------------------------

# This text is part of the cached prompt prefix. Changing it changes every
# request hash, so raise prompt.PROMPT_VERSION when you edit it.
CATALOGUE_PROMPT = """\
Fact catalogue (closed)

Each requires entry and the CEL variable it provides:

  {"fact":"unit","name":N}
      unit[N].enabled (bool), unit[N].active (bool). N is a systemd unit name with its suffix, for example "ssh.service".
  {"fact":"listeners"}
      listeners: list of {proto: "tcp" or "udp", address: string, port: int, process: string}.
      Helper listening(proto, port) is true when any listener has that protocol and port.
  {"fact":"sshd"}
      sshd[k] (string): effective sshd configuration. k is the keyword in lower case and the value is what "sshd -T" prints, for example sshd["permitrootlogin"] == "no".
  {"fact":"nginx"}
      nginx.modules (list of string), nginx.directives (list of {name: string, args: list of string, context: string}).
      Helper nginx_has(name) is true when a directive with that name appears anywhere in the parsed configuration.
  {"fact":"kv","path":P,"format":"space" or "equals"}
      kv[P][key]: list of string tokens, for a file of "Key value value" lines (format "space") or "key = value value" lines (format "equals").
      Keys are lower case. The last assignment of a key wins. Test a token with: "token" in kv[P]["key"].
      In a file with [section] lines (format "equals") use the key "section.key", for example kv[P]["auth.anonymous.enabled"]. A plain key that two sections set is unknown when it is read.
      The value of a key that names a secret is replaced by "<redacted>". Test only whether such a key is set.
      Reading a key that the file does not set gives unknown. Test for the key first with: "key" in kv[P].
  {"fact":"file","path":P}
      file[P].exists (bool), file[P].mode (string of four octal digits such as "0644"), file[P].size (int). Metadata only, never content.
  {"fact":"sysctl","key":K}
      sysctl[K] (string), for example sysctl["kernel.unprivileged_userns_clone"] == "1".
  {"fact":"proc","name":N}
      proc[N].running (bool): a process with that name is running.

Always available without a request: os.id and os.family (strings), and the test "name" in pkg, which is true when that binary package is installed. Nothing else of pkg can be read.

Versions are not in this catalogue. The scanner compares them itself, with the version rows. Files that state the release of the system, such as /etc/os-release, cannot be requested.

Parameter rules
- name: letters, digits and the characters _ . @ : + -, starting with a letter, digit or underscore. No slash and no "..".
- key (sysctl): words separated by dots, no slash.
- path: absolute and clean (no "..", no "//", no trailing slash), under one of /etc/, /usr/lib/systemd/, /lib/systemd/, /usr/local/etc/, /opt/, /proc/sys/. Never /etc/shadow, /etc/gshadow, an SSH host private key, or a file ending in .key or .pem.
- A request carries exactly the parameters shown for its fact. Every other parameter is null.

CEL you may use
- Operators && || ! == != < <= > >= and in, indexing with [ ], field selection with a dot, parentheses, string and integer literals, true and false.
- String methods startsWith, endsWith, contains, matches, and the function size(x).
- List macros exists and all, for example listeners.exists(l, l.proto == "udp" && l.port == 631).

Canonical unknown paths, for the "unknown" list of a scenario
  listeners, sshd, nginx, unit.<name>.enabled, unit.<name>.active, kv.<path>, file.<path>, sysctl.<key>, proc.<name>

What an offline image can and cannot tell
  Known: unit[N].enabled (from unit-file links), kv, file, sshd and the nginx directives (all read from files).
  Unknown: unit[N].active, listeners, proc and sysctl.
"""


def draft_facts(catalogue: Catalogue) -> tuple[str, ...]:
    """The fact names a draft may request: the catalogue without the facts that only carry a version and those it does not know."""
    return tuple(name for name in catalogue.fact_names if name not in FORBIDDEN_FACTS + NOT_OFFERED)


def check_prompt_covers(catalogue: Catalogue) -> None:
    """Fail when the catalogue text for the prompt misses a fact that a draft may request."""
    for fact in draft_facts(catalogue):
        if f'{{"fact":"{fact}"' not in CATALOGUE_PROMPT:
            raise CatalogueDriftError(f"the prompt's catalogue text does not describe the fact {fact!r}")
    for fmt in catalogue.kv_formats:
        if f'"{fmt}"' not in CATALOGUE_PROMPT:
            raise CatalogueDriftError(f"the prompt's catalogue text does not name the kv format {fmt!r}")
