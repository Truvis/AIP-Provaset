"""SUSE's OVAL files, the ones that end with "-affected" (https://www.suse.com/support/security/oval/).

SUSE makes them anew once a day, one file per product, and offers them to tools
under CC BY 4.0. They are the first source of the rows of SUSE, because they
name open flaws too. What they lack comes from the records of SUSE's updates
(bundles/suse_osv.py). The file of Tumbleweed has "fixed in" only, and no open
flaw. A release without a single open flaw gets the other name below, so that
the scanner says what is missing.

A file has one definition per CVE. Its criteria are a list of groups. A group
names products and packages, and it holds when one of the products is there and
one of the packages is in the state that its test describes:

    less than V            fixed in V
    greater than 0         affected, and no update is out
    version equals 0       can never be true: SUSE calls the package not affected
    signature_keyid        who signed the package. Says nothing about the flaw

The tests stand behind the definitions, so a file is read to its end before
anything is known. Several groups can speak about one package of one product.
The definition is true when one of them is, so the worst one stands.

For kernels that take live patches there is a third kind of group. It says that
a kernel below V is not affected when a certain live patch is installed. The
rows do not know live patches. They keep the group about V and leave out this
one, so a host with a live patch is told that its kernel is affected, never the
other way round.

A name in a test is that of a binary package. In the statements without a
version it is mostly the name of the source package: "libexif", where the
package on a host is libexif12.
"""

from __future__ import annotations

import xml.parsers.expat
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Iterator

from . import valid_package

SOURCE_NAME = "suse-oval"
UPDATES_ONLY_NAME = "suse-oval-updates"
LICENCE = "CC-BY-4.0, attribution: SUSE LLC"

FIXED, AFFECTED, NOT_AFFECTED = "fixed", "affected", "not affected"
_PRODUCT, _SIGNATURE, _LIVE_PATCH = "product", "signature", "live patch"

# Deeper criteria than this are no file of SUSE's: they have five levels.
_MAX_DEPTH = 16
_CHUNK = 1 << 20
_MAX_TEXT = 4000


class OvalError(ValueError):
    """The file does not have the known form."""


@dataclass
class Definition:
    """One CVE as it stands in the file."""

    title: str
    severity: str = ""
    vector: str = ""
    description: str = ""
    url: str = ""
    criteria: Any = None  # nested (operator, children), a child is the number of a criterion


@dataclass
class Statement:
    """What a group says about some packages of some products."""

    products: list[str]
    packages: list[tuple[str, str, str]]  # name, status, version ("" unless fixed)


@dataclass
class Document:
    definitions: list[Definition] = field(default_factory=list)
    # number of a criterion -> (id of its test, comment)
    criterions: list[tuple[str, str]] = field(default_factory=list)
    # id of a test -> (kind, package or "", version or "")
    tests: dict[str, tuple[str, str, str]] = field(default_factory=dict)
    time: str = ""


class _Reader:
    """Takes the few elements that matter out of the stream. Nothing else is kept."""

    def __init__(self) -> None:
        self.document = Document()
        self.current: Definition | None = None
        self.stack: list[tuple[str, list[Any]]] = []
        self.known: dict[tuple[str, str], int] = {}
        self.text: list[str] | None = None
        self.size = 0
        self.metadata = False
        self.raw_tests: dict[str, tuple[str, str, str]] = {}  # test -> (check, object, state)
        self.objects: dict[str, str] = {}
        self.states: dict[str, dict[str, tuple[str, str]]] = {}  # state -> element -> (operation, value)
        self.test: list[str] | None = None
        self.item = ""
        self.operation = ""
        parser = xml.parsers.expat.ParserCreate()
        parser.buffer_text = True
        parser.StartElementHandler = self.start
        parser.EndElementHandler = self.end
        parser.CharacterDataHandler = self.data
        parser.StartDoctypeDeclHandler = self.doctype
        self.parser = parser

    def doctype(self, *_: Any) -> None:
        raise OvalError("the file declares a document type, as no OVAL file does")

    def listen(self) -> None:
        self.text, self.size = [], 0

    def data(self, text: str) -> None:
        if self.text is not None and self.size < _MAX_TEXT:
            self.text.append(text)
            self.size += len(text)

    def heard(self) -> str:
        out, self.text = "".join(self.text or ()), None
        return out.strip()

    def start(self, name: str, attrs: dict[str, str]) -> None:
        if name == "criterion":
            if not self.stack or "negate" in attrs:
                raise OvalError("a criterion stands alone or is turned round")
            key = (attrs["test_ref"], attrs.get("comment", ""))
            number = self.known.get(key)
            if number is None:
                number = self.known[key] = len(self.document.criterions)
                self.document.criterions.append(key)
            self.stack[-1][1].append(number)
        elif name == "criteria":
            if "negate" in attrs or len(self.stack) >= _MAX_DEPTH or self.current is None:
                raise OvalError("criteria are turned round, too deep or in no definition")
            self.stack.append((attrs.get("operator", "AND"), []))
        elif name == "definition":
            self.current = Definition("")
        elif self.current is not None:
            if name in ("title", "description", "severity"):
                self.listen()
            elif name == "cve" and not self.current.url:
                self.current.url = attrs.get("href", "")
                scored = attrs.get("cvss3", "").partition("/")[2]
                self.current.vector = scored
        elif name == "rpminfo_test":
            self.test = [attrs["id"], attrs.get("check", ""), "", ""]
        elif name == "object" and self.test:
            self.test[2] = attrs["object_ref"]
        elif name == "state" and self.test:
            self.test[3] = "" if self.test[3] else attrs["state_ref"]
        elif name == "rpminfo_object" or name == "rpminfo_state":
            self.item = attrs["id"]
        elif self.item and name in ("name", "evr", "version", "signature_keyid", "release"):
            self.operation = attrs.get("operation", "equals")
            self.listen()
        elif name == "oval:timestamp":
            self.listen()

    def end(self, name: str) -> None:
        if name == "criteria":
            done = self.stack.pop()
            if self.stack:
                self.stack[-1][1].append(done)
            else:
                assert self.current is not None
                if self.current.criteria is not None:
                    raise OvalError(f"{self.current.title} has two criteria")
                self.current.criteria = done
        elif name == "definition":
            assert self.current is not None
            self.document.definitions.append(self.current)
            self.current = None
        elif self.current is not None:
            if name in ("title", "description", "severity"):
                setattr(self.current, name, self.heard())
        elif name == "rpminfo_test" and self.test:
            test, check, obj, state = self.test
            self.raw_tests[test] = (check, obj, state)
            self.test = None
        elif name == "rpminfo_object" or name == "rpminfo_state":
            self.item = ""
        elif name == "oval:timestamp":
            self.document.time = self.heard()
        elif self.item and name == "name":
            self.objects[self.item] = self.heard()
        elif self.item and self.text is not None:
            self.states.setdefault(self.item, {})[name] = (self.operation, self.heard())

    def finish(self) -> Document:
        for test, (check, obj, state) in self.raw_tests.items():
            self.document.tests[test] = _test(check, self.objects.get(obj, ""), self.states.get(state, {}))
        return self.document


def _test(check: str, package: str, state: dict[str, tuple[str, str]]) -> tuple[str, str, str]:
    """(kind, package, version) of a test. The kind of one that is not known is its description."""
    if check == "none satisfy":
        return _LIVE_PATCH, package, ""
    if "signature_keyid" in state:
        return _SIGNATURE, package, ""
    operation, value = state.get("evr") or state.get("version") or ("", "")
    if operation == "less than":
        return FIXED, package, value.removeprefix("0:")
    if operation == "greater than" and value in ("0", "0:0-0"):
        return AFFECTED, package, ""
    if operation == "equals" and value == "0":
        return NOT_AFFECTED, package, ""
    if operation == "equals" and "version" in state or operation == "greater than or equal" and package.endswith("-release"):
        return _PRODUCT, package, value
    return f"{operation or 'no'} {'evr' if 'evr' in state else 'version'}", package, value


def read(handle: BinaryIO) -> Document:
    """Read a file. Raises OvalError when it is cut off or has another structure."""
    reader = _Reader()
    try:
        while data := handle.read(_CHUNK):
            reader.parser.Parse(data, False)
        reader.parser.Parse(b"", True)
    except xml.parsers.expat.ExpatError as exc:
        raise OvalError(f"not well-formed XML: {exc}") from None
    except KeyError as exc:
        raise OvalError(f"an element has no attribute {exc}") from None
    return reader.finish()


_INSTALLED = " is installed"


def statements(document: Document, definition: Definition) -> Iterator[Statement | str]:
    """The groups of a definition. A string says why a part of it cannot be used."""
    if definition.criteria is None:
        return
    operator, children = definition.criteria
    # One group alone is not wrapped in an OR.
    for group in children if operator == "OR" else [definition.criteria]:
        yield _group(document, group)


def _group(document: Document, group: Any) -> Statement | str:
    if isinstance(group, int) or group[0] != "AND":
        return "a group that is no AND of products and packages"
    out = Statement([], [])
    why = _walk(document, group, out)
    if why:
        return why
    if not out.products:
        return "a group that names no product"
    return out


def _walk(document: Document, node: Any, out: Statement) -> str:
    """Collect products and packages. Inside of a group every package stands for itself, whatever it is nested in."""
    operator, children = node
    if operator not in ("AND", "OR"):
        return f"criteria with the operator {operator[:20]}"
    live = [c for c in children if isinstance(c, int) and _kind(document, c)[0] == _LIVE_PATCH]
    if live:
        return ""  # see the text at the top
    for child in children:
        if not isinstance(child, int):
            if why := _walk(document, child, out):
                return why
            continue
        kind, package, version = _kind(document, child)
        if kind == _PRODUCT:
            comment = document.criterions[child][1]
            if not comment.endswith(_INSTALLED):
                return "a product that is not named"
            out.products.append(comment.removesuffix(_INSTALLED))
        elif kind in (FIXED, AFFECTED, NOT_AFFECTED):
            if not valid_package(package):
                return "a test without a package"
            out.packages.append((package, kind, version))
        elif kind != _SIGNATURE:
            return f"a test that is not known: {kind}"
    return ""


def _kind(document: Document, number: int) -> tuple[str, str, str]:
    test, comment = document.criterions[number]
    known = document.tests.get(test)
    if known is None:
        # Teradata's variant of SLES is told by the kernel that runs, with a test of another kind.
        return (_PRODUCT, "", "") if comment.endswith("-TERADATA" + _INSTALLED) else ("missing", "", "")
    return known
