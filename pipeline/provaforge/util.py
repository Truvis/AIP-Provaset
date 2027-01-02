"""Small helpers shared by every stage: JSON files, hashes, time, text."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

_SECRET_VARIABLES = {"PROVAFORGE_SIGNING_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}

CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


class PipelineError(Exception):
    """A stage could not do its work. The message is shown to the operator."""


def is_cve_id(value: str) -> bool:
    return bool(CVE_ID_RE.match(value))


def require_cve_id(value: str) -> str:
    """Return value when it is a CVE id. It is used as a directory and file name."""
    if not is_cve_id(value):
        raise PipelineError(f"{value!r} is not a CVE id of the form CVE-YYYY-NNNN")
    return value


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def rfc3339(moment: datetime) -> str:
    """Format a time as RFC 3339 in UTC with whole seconds, for example 2026-12-24T00:00:00Z."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_rfc3339(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_ws(text: str) -> str:
    """Collapse every run of whitespace to one space and strip the ends."""
    return " ".join(text.split())


def split_url(url: str) -> SplitResult | None:
    """urlsplit for a URL that came from outside: None when it cannot be parsed.

    urlsplit raises ValueError for some malformed URLs, and the port
    attribute raises for others when it is read. One bad reference in one
    record must not end a run.
    """
    try:
        parts = urlsplit(url)
        parts.port
    except ValueError:
        return None
    return parts


def host_of(url: str) -> str:
    """Lower-case host name of a URL, "" when there is none."""
    parts = split_url(url)
    return (parts.hostname or "").lower() if parts else ""


def parse_json(data: bytes | str) -> Any:
    """json.loads for a document from outside. Every failure is a ValueError.

    A document of a hundred thousand opening brackets makes the parser raise
    RecursionError, which is not one.
    """
    try:
        return json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def child_env() -> dict[str, str]:
    """The environment for a program this package starts: without the signing key and the API credentials."""
    return {name: value for name, value in os.environ.items() if name not in _SECRET_VARIABLES}


def canonical_json(value: Any) -> bytes:
    """Stable JSON bytes for hashing: sorted keys, no extra spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pretty_json(value: Any) -> bytes:
    """JSON bytes for files people read: two-space indent, key order kept, one trailing newline."""
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def read_json(path: Path) -> Any:
    with open(path, "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def read_yaml(path: Path) -> Any:
    """A table that somebody typed. A key that stands twice in one entry is an error: YAML would take the second one and
    say nothing, and what the first one held would be lost."""
    import yaml

    class Strict(yaml.SafeLoader):
        pass

    def mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> Any:
        seen = set()
        for key, _ in node.value:
            if key.value in seen:
                raise PipelineError(f"{Path(path).name}, line {key.start_mark.line + 1}: {key.value} stands twice in one entry")
            seen.add(key.value)
        return yaml.SafeLoader.construct_yaml_map(loader, node)

    Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return yaml.load(Path(path).read_text(encoding="utf-8"), Strict)  # noqa: S506, a SafeLoader


def write_bytes_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write data to a temporary file in the same directory and rename it into place."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".provaforge-", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):  # Windows has no modes
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise


def write_json(path: Path, value: Any, mode: int = 0o644) -> None:
    write_bytes_atomic(path, pretty_json(value), mode)


def write_text(path: Path, text: str) -> None:
    write_bytes_atomic(path, text.encode("utf-8"))


def warn(message: str) -> None:
    print(f"provaforge: warning: {message}", file=sys.stderr)


def loud_warning(message: str) -> None:
    """A warning that must not be missed in a log, for example a skipped validation step."""
    bar = "!" * 72
    print(f"{bar}\nprovaforge: WARNING: {message}\n{bar}", file=sys.stderr)


def info(message: str) -> None:
    print(f"provaforge: {message}", file=sys.stderr)


NOW = "PROVAFORGE_NOW"  # names the file in which a program says what it is at


def now_at(text: str) -> None:
    """Say in a few words what this program does at this moment, for a person who waits. Without the file nobody asks."""
    if path := os.environ.get(NOW):
        try:
            Path(path).write_text(text + "\n", encoding="utf-8")
        except OSError:
            pass  # a full disk is said by whoever writes the data


def truncate(text: str, limit: int) -> str:
    """Cut text to limit characters without splitting a word when that is cheap."""
    if len(text) <= limit:
        return text
    cut = text[: limit - 3]
    space = cut.rfind(" ")
    if space > limit * 0.6:
        cut = cut[:space]
    return cut.rstrip() + "..."
