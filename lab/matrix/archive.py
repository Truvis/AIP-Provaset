"""The one way in: a small proxy on the lab machine that fetches from a few archives and keeps every file.

A container has no way out. While a program is installed, one port inside of the
container leads to this proxy, and the port is gone before anything is tested.
The proxy answers GET and HEAD, only for hosts that the table names, and always
asks them over HTTPS. Each file is kept with its SHA-256, so the lab can say
which files a machine was made of, and a second run asks nobody.

The packages are checked twice: by apt and dnf against the signature of the
distribution, and here against files.lock.yaml.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Self

PORT = 3142
AGENT = "provaset-matrix-lab"
AGAIN = (429, 500, 502, 503, 504)
LARGEST = 2 << 30


class ArchiveError(Exception):
    """A file could not be fetched, or it is not the expected one."""


class NotListed(ArchiveError):
    """A host that the table does not name."""


@dataclass(frozen=True)
class File:
    url: str
    sha256: str
    size: int
    path: Path


class _OnlyListed(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to a listed host and only over HTTPS."""

    def __init__(self, hosts: frozenset[str]) -> None:
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        parts = urllib.parse.urlsplit(newurl)
        if parts.hostname not in self.hosts:
            raise NotListed(f"{req.full_url} leads to {parts.hostname}, which is not on the list")
        return super().redirect_request(req, fp, code, msg, headers, urllib.parse.urlunsplit(parts._replace(scheme="https", netloc=parts.hostname)))


class Archive:
    """Fetches and keeps files. Also the proxy, between start() and stop()."""

    def __init__(self, directory: Path, hosts: list[str], *, port: int = PORT, opener: urllib.request.OpenerDirector | None = None, pause: float = 5.0) -> None:
        self.directory, self.hosts, self.port, self.pause = directory, frozenset(hosts), port, pause
        directory.mkdir(parents=True, exist_ok=True)
        self.opener = opener or urllib.request.build_opener(_OnlyListed(self.hosts))
        self.locks: dict[str, threading.Lock] = {}
        self.guard = threading.Lock()
        self.served: dict[str, File] = {}
        self.server: http.server.ThreadingHTTPServer | None = None

    # ---- files -------------------------------------------------------------

    def fetch(self, url: str, sha256: str | None = None) -> File:
        """The file behind an address, from the store when it is there. Raises FileNotFoundError when the archive has none."""
        parts = urllib.parse.urlsplit(url)
        if parts.hostname not in self.hosts or parts.username or parts.port not in (None, 80, 443):
            raise NotListed(f"{parts.hostname or url} is not on the list of archives")
        url = urllib.parse.urlunsplit(("https", parts.hostname, parts.path or "/", parts.query, ""))
        key = hashlib.sha256(url.encode()).hexdigest()
        with self.guard:
            lock = self.locks.setdefault(key, threading.Lock())
        with lock:
            note, path = self.directory / f"{key}.json", self.directory / key
            if not (note.is_file() and path.is_file()):
                self._download(url, path, note)
            seen = json.loads(note.read_text(encoding="utf-8"))
        file = File(url, seen["sha256"], seen["size"], path)
        if sha256 and file.sha256 != sha256:
            raise ArchiveError(f"{url} has the SHA-256 {file.sha256}, expected was {sha256}")
        self.served[url] = file
        return file

    def _download(self, url: str, path: Path, note: Path) -> None:
        part = path.with_suffix(".part")
        for turn in range(5):
            digest, size = hashlib.sha256(), 0
            try:
                request = urllib.request.Request(url, headers={"User-Agent": AGENT})
                with self.opener.open(request, timeout=120) as answer, part.open("wb") as out:
                    wanted = answer.headers.get("Content-Length")
                    changed = answer.headers.get("Last-Modified")
                    while block := answer.read(1 << 18):
                        size += len(block)
                        if size > LARGEST:
                            raise ArchiveError(f"{url} is larger than {LARGEST} bytes")
                        digest.update(block)
                        out.write(block)
                if wanted and int(wanted) != size:
                    raise OSError(f"{size} of {wanted} bytes came")
            except urllib.error.HTTPError as exc:
                if exc.code in (403, 404, 410):
                    raise FileNotFoundError(f"{url}: {exc.code}") from None
                problem = f"answer {exc.code}"
                if exc.code not in AGAIN:
                    raise ArchiveError(f"{url}: {problem}") from None
            except OSError as exc:  # also URLError and a time-out
                problem = str(exc)[:200]
            else:
                part.replace(path)
                part.write_text(json.dumps({"url": url, "sha256": digest.hexdigest(), "size": size, "changed": changed}) + "\n", encoding="utf-8")
                part.replace(note)  # half a note would stop every later run
                return
            finally:
                part.unlink(missing_ok=True)
            time.sleep(self.pause * (turn + 1))
        raise ArchiveError(f"{url}: {problem}, five times")

    def forget(self) -> None:
        """Starts a new list of the files that were handed out."""
        self.served = {}

    # ---- proxy ---------------------------------------------------------------

    def start(self) -> None:
        archive = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 600

            def log_message(self, *_: object) -> None:
                pass

            def refuse(self, code: int, why: str) -> None:
                body = (why + "\n").encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:
                if not self.path.startswith("http://"):
                    return self.refuse(400, "This proxy takes whole http addresses. It asks the archive over https itself")
                try:
                    file = archive.fetch(self.path)
                except FileNotFoundError as exc:
                    return self.refuse(404, str(exc))
                except ArchiveError as exc:
                    return self.refuse(403 if isinstance(exc, NotListed) else 502, str(exc))
                changed = json.loads((archive.directory / f"{file.path.name}.json").read_text(encoding="utf-8")).get("changed")
                self.send_response(200)
                self.send_header("Content-Length", str(file.size))
                self.send_header("Content-Type", "application/octet-stream")
                if changed:
                    self.send_header("Last-Modified", changed)
                self.end_headers()
                if self.command != "HEAD":
                    with file.path.open("rb") as source:
                        while block := source.read(1 << 18):
                            self.wfile.write(block)

            do_HEAD = do_GET

        try:
            self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        except OSError as exc:
            raise ArchiveError(f"port {self.port} of this machine is in use: {exc.strerror}") from None
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
