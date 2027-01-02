"""One large difference between two sources, as Ubuntu publishes it for every build of its kernel, and what it makes of a file.

Nothing is unpacked to the disk, no name of a file becomes a path, and no program of the package is run.

Every line that a difference shows as it was has to stand there. A difference that does not fit is refused as a whole: a
source with one wrong line could call a flaw the same that is another one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from ..bundles.model import FeedError

# Two lines name a file, and its first hunk follows at once. Inside of a hunk the same three lines can stand only where a line
# "-- a" went and a line "++ b" came in front of the next hunk. Then the lines of the hunk do not add up, and it is refused.
_FILE = re.compile(rb"^--- ([^\n]+)\n\+\+\+ ([^\n]+)\n(?=@@ )", re.M)
_HUNK = re.compile(rb"@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@")
_BETWEEN = re.compile(rb"(?:diff |index |Index: |=+$|only in patch[0-9]:|unchanged:|new file mode |deleted file mode |old mode |new mode |\s*$)")
NOTHING = b"/dev/null"


@dataclass
class Difference:
    """What one difference does: a file to its hunks, in their order, and the files that it takes away."""

    hunks: dict[str, list[bytes]] = field(default_factory=dict)
    gone: set[str] = field(default_factory=set)


def _path(raw: bytes) -> str:
    """The name of a file in the head of its hunks, without the directory in front and without the time behind it."""
    name = raw.split(b"\t")[0].rstrip().decode("utf-8", "replace").partition("/")[2]
    if not name or name.startswith("/") or ".." in name.split("/"):
        raise FeedError(f"a difference names a file {raw[:100]!r}")
    return name


def files_of(text: bytes) -> Iterator[tuple[bytes, bytes, bytes]]:
    """(name before, name after, hunks) of each file of a difference."""
    found = list(_FILE.finditer(text))
    for i, head in enumerate(found):
        yield head[1], head[2], text[head.end() : found[i + 1].start() if i + 1 < len(found) else len(text)]


def read(text: bytes) -> Difference:
    """A difference in the form of diff -u. A file that it takes away as a whole is gone afterwards."""
    out = Difference()
    for old, new, hunks in files_of(text):
        gone = new.split(b"\t")[0].strip() == NOTHING
        name = _path(old if gone else new)
        out.hunks.setdefault(name, []).append(hunks)
        (out.gone.add if gone else out.gone.discard)(name)
    return out


def _lines(text: bytes) -> list[bytes]:
    """The lines with their ends. bytes.splitlines would end one at a carriage return too."""
    parts = text.split(b"\n")
    return [part + b"\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def apply(before: bytes, hunks: bytes, name: str) -> bytes:
    """A file after some hunks. They have to fit to the letter and in their place."""
    was, text = _lines(before), _lines(hunks)
    out: list[bytes] = []
    at = i = 0  # how far the old file and the hunks are read

    def no(why: str) -> FeedError:
        return FeedError(f"the difference about {name} does not fit: {why}")

    while i < len(text):
        head = _HUNK.match(text[i])
        if head is None:
            if all(_BETWEEN.match(line) for line in text[i:]):
                break
            raise no(f"{text[i][:60]!r} is no hunk")
        left, right = (int(head[n]) if head[n] is not None else 1 for n in (2, 4))
        start, i = int(head[1]) - (left > 0), i + 1
        old: list[bytes] = []
        new: list[bytes] = []
        while len(old) < left or len(new) < right:
            if i >= len(text):
                raise no("it is cut off")
            line = text[i]
            sign, body = (b" ", line) if line == b"\n" else (line[:1], line[1:])  # a tool has cut off the room behind an empty line
            if i + 1 < len(text) and text[i + 1].startswith(b"\\"):
                body, i = body.removesuffix(b"\n"), i + 1
            i += 1
            if sign not in (b" ", b"-", b"+"):
                raise no(f"{line[:60]!r} is no line of a hunk")
            if sign != b"+":
                old.append(body)
            if sign != b"-":
                new.append(body)
        if len(old) != left or len(new) != right:
            raise no("a hunk has more lines than it says")
        if not at <= start <= len(was) or was[start : start + left] != old:
            raise no(f"its hunk at line {head[1].decode()} finds other lines there")
        out += was[at:start] + new
        at = start + left
    return b"".join(out + was[at:])


def after(before: bytes | None, difference: Difference, name: str) -> bytes | None:
    """A file as a difference leaves it. None for one that is not there."""
    body = before
    for hunks in difference.hunks.get(name, ()):
        body = apply(body or b"", hunks, name)
    return None if name in difference.gone else body
