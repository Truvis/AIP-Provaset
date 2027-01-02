"""Stage 7, release: rebuild and sign the content index. Also the keygen helper.

Formats are those of SPEC section 7:

    index.json       the index, validated by schema/index.schema.json
    index.json.sig   {"key_id", "algorithm": "ed25519", "signature": base64 of the
                     Ed25519 signature over the exact bytes of index.json}
    keys/<id>.json   {"key_id", "algorithm": "ed25519", "public_key": base64 of the 32 raw bytes}

The signing key is JSON, {"key_id", "algorithm": "ed25519", "private_key":
base64 of the 32 byte seed}, read from a file or from the PROVAFORGE_SIGNING_KEY
environment variable. This stage is meant to run in CI on the default branch
after a person has reviewed and merged the proposals.

Review gate: a detection whose provenance.reviewed_by names nobody stops the
release, and so does one of tier draft. For development, allow_unreviewed
lifts the first rule and only the first, and only for a signing key whose id
starts with "dev-".

Bundles (SPEC section 7.1) cannot be reviewed row by row. One person looks at the
summary of the changes, and that is enough for a release (docs/COVERAGE.md
section 1). The person's approval is a file that "provaforge approve" writes and
that is merged: <content>/approvals/<id>/approval.json, beside the change report
it is about. The report is made again here from the files, and nothing is
released unless it is the same to the byte. signing.py then checks every bundle
against the approvals once more, by itself. No option names a person. With
allow_unreviewed and a development key a batch that nobody has approved goes
through, and the index then names nobody.

Links to threat reports (SPEC section 7.3) are a small file that a person reads in a
pull request, like a detection. They come from content/intel, are checked again here
and go into an index with any key.
"""

from __future__ import annotations

import json
import os
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config, platforms, register, retired, schemas, signing, taxonomy, versions
from .assemble import find_provaset, run_provaset
from .bundles import attacks as attack_lists
from .bundles import files as bundle_files
from .bundles import makers as bundle_makers
from .bundles import manifest as bundle_manifest
from .bundles import report as bundle_report
from .bundles.build import MANIFEST, REPORT
from .bundles.model import FIXED, SUBSCRIPTION, UNFIXED, FeedError
from .feeds import BINARY
from .applies import rules as applies_rules
from .applies import write as applies
from .intel import links as intel_links
from .intel import notes as attack_notes
from .kernelparts import write as kernelparts
from .signing import (
    DEV_KEY_PREFIX,
    INDEX_FILE,
    KEY_ID_RE,
    SIGNATURE_FILE,
    SigningKey,
    signature_document,
    verify_signature,
    write_signed_index,
)
from .util import (
    PipelineError,
    info,
    loud_warning,
    parse_json,
    parse_rfc3339,
    pretty_json,
    read_json,
    rfc3339,
    sha256_hex,
    utc_now,
    write_bytes_atomic,
)

DEFAULT_EXPIRES_DAYS = signing.VALID_DAYS
# The step that signs knows these seven and takes no other: a new one is added in signing.py.
#   DEFAULT_MIN_ENGINE  the first engine of all
#   MIN_ENGINE_11       the first one that reads an index of schema version 1.1
#   MIN_ENGINE_12       the first one that knows labels, rows files of version 1.1, the vendor of a package and an index
#                       of version 1.2. It takes a revoked detection back without the rows of the feeds
#   MIN_ENGINE_BOTH     the first one that reads rows files of version 1.2
#   MIN_ENGINE_14       the first one that reads an index of version 1.3 with links to threat reports and lists about
#                       attacks, and one of version 1.4: rows about Windows, systems, programs and libraries, and the
#                       table of what gets no security fixes any more
#   MIN_ENGINE_16       the first one that reads an index of version 1.6: what the flaws of a release take. Two states of the main
#                       branch called themselves 0.5.0, and the older one takes such an index for a broken one
#   MIN_ENGINE_BUILDS   the first one that reads a file about what flaws take of version 1.1: which builds of a kernel were read,
#                       and for which of them code has carried an answer. The one before takes such a file for a broken one
DEFAULT_MIN_ENGINE, MIN_ENGINE_11, MIN_ENGINE_12, MIN_ENGINE_BOTH, MIN_ENGINE_14, MIN_ENGINE_16, MIN_ENGINE_BUILDS = signing.ENGINES
MIN_ENGINE_13 = MIN_ENGINE_14
# MIN_ENGINE_15 is the first one that reads an index of version 1.5: in which part of the kernel a flaw is.
MIN_ENGINE_15 = MIN_ENGINE_14
# What a detection can ask for that engine 0.2.0 knows. Any other word needs 0.3.0.
_OLD_FACTS = frozenset("unit listeners sshd nginx kv file sysctl proc product kernel kmod ini directives httpd xmlconf php jsonconf yamlconf".split())
_OLD_FORMATS = frozenset("space equals samba grafana airflow redis postfix squid tomcat-server tomcat-web imagemagick activemq docker mongod".split())
MAX_SIGNATURE_BYTES = 16 * 1024
# A higher number in an earlier index is a mistake or an attack: scanners never
# accept a lower one again, so signing its successor would end all updates.
MAX_PLAUSIBLE_VERSION = signing.MAX_PLAUSIBLE_VERSION


# --- keys -----------------------------------------------------------------------


def load_signing_key(key_file: Path | None = None) -> SigningKey:
    """signing.load_signing_key with the error type of the command line."""
    try:
        return signing.load_signing_key(key_file)
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None


def keygen(directory: Path, key_id: str = "dev-1", force: bool = False) -> dict[str, str]:
    """Create a development key pair: <dir>/<key id>.private.json (mode 0600) and <key id>.public.json.

    The file names and formats match "make dev-keys". A key made here is for
    the lab and for local runs. Release keys are created and held outside the
    repository.
    """
    if not KEY_ID_RE.match(key_id):
        raise PipelineError(f"key id {key_id!r} must match {KEY_ID_RE.pattern}")
    directory = Path(directory)
    private_path = directory / f"{key_id}.private.json"
    public_path = directory / f"{key_id}.public.json"
    if not force:
        for path in (private_path, public_path):
            if path.exists():
                raise PipelineError(f"{path} exists; use --force to replace it")
    if not directory.exists():
        # A directory that already exists keeps its mode. It may be shared.
        directory.mkdir(parents=True)
        os.chmod(directory, 0o700)
    key = SigningKey(key_id, Ed25519PrivateKey.generate())
    write_bytes_atomic(private_path, pretty_json(key.private_document()), mode=0o600)
    write_bytes_atomic(public_path, pretty_json(key.public_document()), mode=0o644)
    return {"key_id": key_id, "private": str(private_path), "public": str(public_path)}


def check_index(index_bytes: bytes, signature_bytes: bytes, trusted: list[dict[str, Any]]) -> str:
    """The result a scanner reaches for an index, its signature file and a list of trusted public keys.

    The steps run in the scanner's order: nothing looks inside the index
    before the signature over its exact bytes has verified. The result names
    are those of internal/content/testdata/vectors: ok, missing_signature,
    bad_signature, unknown_key or invalid_index.
    """
    if not signature_bytes.strip():
        return "missing_signature"
    if len(signature_bytes) > MAX_SIGNATURE_BYTES:
        return "bad_signature"
    try:
        signature = parse_json(signature_bytes)
    except ValueError:
        return "bad_signature"
    if schemas.schema_errors(schemas.SIGNATURE_REF, signature):
        return "bad_signature"
    keys = [key for key in trusted if key.get("key_id") == signature["key_id"]]
    if not keys:
        return "unknown_key"
    if not any(verify_signature(index_bytes, signature, key) for key in keys):
        return "bad_signature"
    return check_content(index_bytes)


def check_content(index_bytes: bytes) -> str:
    """"ok" or "invalid_index" for the bytes of an index, whoever signed them."""
    try:
        index = parse_json(index_bytes)
    except ValueError:
        return "invalid_index"
    if len(index_bytes) > config.MAX_INDEX_BYTES or schemas.schema_errors(schemas.INDEX_REF, index):
        return "invalid_index"
    ids = [entry["id"] for entry in index["entries"]]
    if len(ids) != len(set(ids)) or any(e["path"] != f"detections/{e['id']}.json" for e in index["entries"]):
        return "invalid_index"
    paths = [bundle["path"] for bundle in index.get("bundles", [])]
    if len(paths) != len(set(paths)) or any(b["path"] != bundle_path(b) for b in index.get("bundles", [])):
        return "invalid_index"
    return "ok"


def bundle_path(entry: dict[str, Any]) -> str:
    """The only path an index may list for a bundle."""
    if entry["kind"] == "rows":
        return f"rows/{entry['distro']}-{entry['release']}.jsonl.gz"
    if entry["kind"] == intel_links.KIND:
        return f"{intel_links.DIRECTORY}/{entry['feed']}.json"
    if entry["kind"] == attack_lists.KIND:
        return attack_lists.path_of(entry["feed"])
    if entry["kind"] == "kernel":
        return kernelparts.PATH
    if entry["kind"] == "applies":
        return applies.path_of(entry["distro"], entry["release"])
    return f"meta/{entry['year']}.jsonl.gz" if entry["kind"] == "meta" else bundle_files.SIGNALS_PATH


# --- the index ------------------------------------------------------------------


def is_reviewed(document: dict[str, Any]) -> bool:
    """True when provenance.reviewed_by names at least one person."""
    return any(name.strip() for name in document["provenance"].get("reviewed_by") or [])


def _load_detections(content: Path, allow_unreviewed: bool) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Index entries for every detection file, the problems that block a release, and the unreviewed ids let through."""
    entries: list[dict[str, Any]] = []
    problems: list[str] = []
    unreviewed: list[str] = []
    directory = content / "detections"
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        raw = path.read_bytes()
        name = path.name
        if len(raw) > config.MAX_DETECTION_BYTES:
            problems.append(f"{name}: {len(raw)} bytes is over the cap of {config.MAX_DETECTION_BYTES}")
            continue
        try:
            document = parse_json(raw)
        except ValueError as exc:
            problems.append(f"{name}: not JSON: {exc}")
            continue
        errors = schemas.schema_errors(schemas.DETECTION_REF, document)
        if errors:
            problems.append(f"{name}: fails the detection schema: {errors[0]}")
            continue
        if f"{document['id']}.json" != name:
            problems.append(f"{name}: the file name does not match the id {document['id']!r}")
            continue
        tier = document["validation"]["tier"]
        if tier == "draft":
            problems.append(f"{name}: tier is draft; a draft is never released")
            continue
        if not is_reviewed(document):
            if not allow_unreviewed:
                problems.append(f"{name}: provenance.reviewed_by is empty; a person has to review it and add their name")
                continue
            unreviewed.append(document["id"])
        entries.append(
            {
                "id": document["id"],
                "path": f"detections/{name}",
                "sha256": sha256_hex(raw),
                "size": len(raw),
                "tier": tier,
            }
        )
    return entries, problems, unreviewed


def _previous(directory: Path, trusted: list[dict[str, Any]], accept_unverified: bool) -> dict[str, Any]:
    """The signed index in a directory, an empty one of version 0 when there is none.

    Its version, its revoked ids and rows and its bundles decide what the next
    index says, so they are believed only when the signature verifies against
    a key in content/keys. An index that somebody edited could otherwise drop
    a revocation or raise the version so far that no later release is possible.
    """
    index_path = directory / INDEX_FILE
    if not index_path.is_file():
        return {"content_version": 0, "revoked": [], "revoked_rows": [], "bundles": [], "sha256": None}
    index_bytes = index_path.read_bytes()
    signature_path = directory / SIGNATURE_FILE
    result = check_index(index_bytes, signature_path.read_bytes() if signature_path.is_file() else b"", trusted)
    if accept_unverified and result != "ok" and check_content(index_bytes) != "ok":
        # The option stands in for the signature and never for the form: the
        # paths of an index that somebody edited would be read and deleted.
        result = "invalid_index"
    if result == "invalid_index" or (result != "ok" and not accept_unverified):
        raise PipelineError(
            f"{index_path} cannot be used as the previous index: {result.replace('_', ' ')}. Its version and its revoked list "
            "carry over into the new index, so its signature has to verify against a key in content/keys. "
            "Restore the last released files. After a key was removed, --accept-unverified-previous takes the file as it is."
        )
    index = parse_json(index_bytes)
    if result != "ok":
        loud_warning(
            f"release: the signature of {index_path} does not verify ({result.replace('_', ' ')}) and was accepted by option. "
            f"The new index continues from version {index['content_version']} and revokes {', '.join(index['revoked']) or 'nothing'}. Check both by hand."
        )
    version = index["content_version"]
    if version > MAX_PLAUSIBLE_VERSION:
        raise PipelineError(f"{index_path}: content_version {version} is not plausible (over {MAX_PLAUSIBLE_VERSION}). Nothing was signed.")
    return {"revoked_rows": [], "bundles": [], **index, "sha256": sha256_hex(index_bytes)}


# --- bundles ----------------------------------------------------------------------


def parse_row(text: str) -> dict[str, str]:
    """CVE/distro/release/package, or CVE/distro/release/package/module:stream."""
    parts = text.strip().split("/")
    if len(parts) not in (4, 5):
        raise PipelineError(f"{text!r} is not a row: write CVE-YYYY-NNNN/distro/release/package, and /module:stream behind it for a module")
    row = dict(zip(("id", "distro", "release", "package", "module"), parts))
    errors = schemas.schema_errors(schemas.INDEX_REF + "#/$defs/revoked_row", row)
    if errors:
        raise PipelineError(f"{text!r} is not a row: {errors[0]}")
    return row


def _row_key(row: dict[str, str]) -> tuple[str, ...]:
    return tuple(row.get(key, "") for key in ("id", "distro", "release", "package", "module"))


def read_batch(
    directory: Path, in_use: Path, bundles_in_use: list[dict[str, Any]], *, today: date, oldest: int | None = None, same_release: bool = False,
) -> tuple[dict[str, Any], bytes, list[str]]:
    """(manifest, change report, reasons why the gate is closed) of a directory made by "provaforge bundle".

    The report is made again from the files and has to be the same to the byte,
    and it has to compare with bundles_in_use, whose files are in in_use. So
    whoever reads it, reads about exactly these files. Used by the person's step,
    by the offer and by the release.

    The job that made the directory ran on what others wrote. Everything in its
    manifest that gets into the report is checked first (bundles/manifest.py).
    oldest is how many days old the batch may be. same_release wants the index in
    in_use to be the very one that the batch was compared with, and not only one
    with the same version data.
    """
    directory = Path(directory)
    try:
        manifest = read_json(directory / MANIFEST)
        text = (directory / REPORT).read_bytes()
        bundle_manifest.check_form(manifest)
    except (OSError, ValueError) as exc:
        raise PipelineError(f"{directory} was not made by provaforge bundle: {type(exc).__name__}: {exc}") from None
    entries, compared_with = manifest["bundles"], manifest["previous"]
    if (compared_with or {"bundles": []})["bundles"] != bundles_in_use:
        raise PipelineError(f"the change report compares with other version data than the one in {in_use}. Run provaforge bundle again, and read and approve the new report")
    for entry in entries:
        errors = schemas.schema_errors(schemas.INDEX_REF + "#/$defs/bundle", entry)
        if errors or entry["path"] != bundle_path(entry):
            raise PipelineError(f"{directory / MANIFEST}: a bundle entry is not valid: {errors[0] if errors else entry['path']}")
    index = Path(in_use) / INDEX_FILE
    raw = index.read_bytes() if index.is_file() else None
    try:
        if wrong := bundle_manifest.problems(manifest, directory, raw, today=today, oldest=oldest, same_release=same_release):
            raise PipelineError(f"{directory / MANIFEST} is not what provaforge bundle writes: " + "; ".join(wrong[:5]))
        again, stops = bundle_report.make(manifest, directory, in_use if compared_with else None)
        for entry in entries:
            if entry["kind"] == "kernel":
                kernelparts.read(bundle_files.raw_of(directory, entry))
            elif entry["kind"] == "applies":
                applies.read(bundle_files.raw_of(directory, entry), entry["path"])
            elif entry["kind"] != "rows":  # the report does not open one that did not change
                bundle_files.head(directory, entry)
    except FeedError as exc:
        raise PipelineError(f"the bundles in {directory} cannot be used: {exc}") from None
    if again != text:
        raise PipelineError(f"the files in {directory} are not the ones that {REPORT} describes. Something changed after the report was made, a file or this program itself. Run provaforge bundle again")
    return manifest, text, stops


def _take_bundles(directory: Path, content: Path, previous: dict[str, Any], *, unapproved: bool, now: datetime) -> list[dict[str, Any]]:
    """The index entries of a directory made by "provaforge bundle", after checking that it is what a person approved.

    An entry whose file did not change keeps the approval it has. Every other
    one gets the approval of this report, which stands in content/approvals.

    unapproved is for a lab: when nobody has approved the report, the index
    names nobody. Every other check is the same, the gate included.
    """
    in_use = signing.feed_bundles(previous["bundles"])
    manifest, text, stops = read_batch(directory, content, in_use, today=now.date())
    digest = sha256_hex(text)
    try:
        approval = signing.find_approval(content, digest, now)
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None
    if approval is None and not unapproved:
        others = [f"{a['approved_by']} on {a['approved_on']}" for a in signing.waiting(content, in_use, previous["content_version"], now)]
        raise PipelineError(
            f"nobody has approved the change report of {directory}: there is no {signing.approval_dir(content, digest) / signing.APPROVAL_FILE}. "
            "One person reads the report and runs provaforge approve, and the file that it writes is merged."
            + (f" There is an approval by {', '.join(others)} for another report. It holds for the files of that report only." if others else "")
        )
    if approval is None and stops:
        raise PipelineError("the gate of the change report is closed: " + "; ".join(stops) + ". Find out why. When it is right, run provaforge bundle with --accept-move")
    known = {(e["path"], e["sha256"]): e.get("batch") for e in in_use}
    batch = {"approved_by": approval["approved_by"], "report_sha256": digest} if approval else None
    out = []
    for entry in manifest["bundles"]:
        mine = known.get((entry["path"], entry["sha256"])) or batch
        out.append({**{k: v for k, v in entry.items() if k != "batch"}, **({"batch": mine} if mine else {})})
    return out


def _outdated(
    content: Path, entries: list[dict[str, Any]], directory: Path, listed: list[dict[str, Any]], taken_back: set[tuple[str, ...]],
) -> list[str]:
    """Rows of detections that call a version fixed which the feed in the same index calls affected.

    A distribution that has to fix a flaw a second time raises the fixed version. The feed has that on the next day,
    and the row of a detection stays as somebody wrote it. The scanner says "version unknown" for the versions
    between the two. Here somebody can still find out which one is right.
    """
    by_release = {(e["distro"], e["release"]): e for e in listed if e["kind"] == "rows"}  # no detection has a row about a system of format 1.3
    loaded: dict[tuple[str, str], Any] = {}
    problems = []
    for entry in entries:
        document = parse_json((content / entry["path"]).read_bytes())
        cves = [i for i in (document["id"], *document["aliases"]) if i.startswith("CVE-")]
        for row in document["applicability"]["rows"]:
            where = (row.get("distro", ""), row.get("release", ""))
            if row.get("status") != "fixed" or row.get("ecosystem") not in (versions.DEB, versions.RPM, versions.APK) or where not in by_release:
                continue
            if where not in loaded:
                loaded[where] = bundle_files.read_rows(directory, by_release[where])
            prefix = "" if row["package_kind"] == "source" else BINARY
            stated = loaded[where].packages.get((prefix + row["package"], row.get("module", "")), {})
            for cve in cves:
                if (cve, *where, row["package"], row.get("module", "")) in taken_back:
                    continue
                status, version = (stated.get(cve.removeprefix("CVE-")) or ("", ""))[:2]
                if status == UNFIXED:
                    said = "has no fix"
                elif status in (FIXED, SUBSCRIPTION) and versions.compare(row["ecosystem"], row["fixed"], version) < 0:
                    said = f"is fixed in {version}"
                else:
                    continue
                problems.append(f"{document['id']}: row {row['id']} says that {row['package']} is fixed in {row['fixed']}, and in {by_release[where]['path']} {cve} {said}")
    return problems


def _sources(content: Path, listed: list[dict[str, Any]], bundles: Path | None = None, *, links: list[dict[str, Any]] | None = None) -> list[str]:
    """One line for every source whose data this release passes on: who, where, under which licence, and what we owe.

    The terms stop nothing here. Refused is the data of a closed source, which
    is not public or was written by another scanner maker, and a bundle whose
    feed no entry names, because nobody could say where its data is from.
    A row in a detection is a single fact that a person looked at. It may come
    from a page without an entry. links are the entries that _take_links has checked.
    """
    known = register.load()
    used: dict[str, register.Source] = {}
    problems = []
    for entry in links or []:
        if entry["feed"] != attack_notes.FEED:  # our own claims name their pages one by one
            source = known.of_feed(entry["feed"])
            used[source.id] = source
    for entry in listed:
        where = bundles or content
        feeds = [entry["feed"], *bundle_files.COMPLETED_FROM.get(entry["feed"], ())]
        # The files were checked against their entries before.
        written = bundle_files.format_of(where, entry) if (where / entry["path"]).is_file() else ""
        second = bundle_files.PUBLISHED_FROM.get(entry["feed"])
        if second and written == bundle_files.ROWS_FORMAT:
            feeds.append(second)
        if written == bundle_makers.FORMAT:
            feeds = bundle_makers.feeds_of(bundle_makers.header_of(where, entry))
        for feed in feeds:
            try:
                source = known.of_feed(feed)
            except register.NotAllowed as exc:
                problems.append(f"{entry['path']}: {exc}")
                continue
            used[source.id] = source
            if source.closed:
                problems.append(f"{entry['path']}: {source.why_not()}")
    directory = content / "detections"
    for path in sorted(directory.rglob("*.json")) if directory.is_dir() else []:
        for row in parse_json(path.read_bytes())["applicability"]["rows"]:
            try:
                source = known.of_feed(row["source"]["name"])
            except register.NotAllowed:
                continue
            used[source.id] = source
            if source.closed:
                problems.append(f"{path.name}: {source.why_not()}")
    if problems:
        raise PipelineError("release refused:\n  " + "\n  ".join(sorted(set(problems))))
    return [f"{source.attribution()}. Owed: {source.owed()}" for _, source in sorted(used.items())]


def _check_in_place(content: Path, entries: list[dict[str, Any]]) -> None:
    """The bundles that stay in the index have to be the files in the content directory."""
    for entry in entries:
        path = content / entry["path"]
        raw = path.read_bytes() if path.is_file() else b""
        if len(raw) != entry["size"] or sha256_hex(raw) != entry["sha256"]:
            raise PipelineError(f"{path} is not the bundle that the index in use lists. Restore the last released files, or take it out with --drop-bundle {entry['path']}")


def _needs_new_engine(document: dict[str, Any]) -> bool:
    """Whether engine 0.2.0 would refuse a detection. It refuses every field and every word it does not know."""
    for request in document["requires"]:
        if request["fact"] not in _OLD_FACTS or request.get("format", "space") not in _OLD_FORMATS:
            return True
    conditions = [document.get("exposure") or {}, *(document.get("mitigations") or [])]
    if any(name in condition for condition in conditions for name in ("met", "not_met", "setting", "file", "side_effect")):
        return True
    packages = [p for test in document["tests"] for p in (test["facts"].get("pkg") or {}).values()]
    return "taxonomy" in document or any("vendor" in p for p in packages)


def _taken_back(content: Path) -> list[dict[str, Any]]:
    """The entries of withdrawn.yaml, read the way the catalogue reads them and the way the signing step does."""
    if not (Path(content) / taxonomy.WITHDRAWN_FILE).is_file():
        return []
    entries = taxonomy.load_withdrawn(content, taxonomy.load_taxonomy(content))
    try:
        plain = signing.load_withdrawn(content)
    except signing.SigningError as exc:
        raise PipelineError(str(exc)) from None
    if plain != entries:
        raise PipelineError(f"{Path(content) / taxonomy.WITHDRAWN_FILE}: the signing step reads other entries than a YAML reader. Write them in the plain form that the head of the file shows")
    return entries


def _take_links(content: Path, previous: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    """The entries for the links to threat reports and for our own claims about attacks, after every check of links.py and notes.py. They never go back in time."""
    entries = intel_links.index_entries(content, now) + attack_notes.index_entries(content, now)
    for entry in entries:
        for old in previous["bundles"]:
            if old["path"] == entry["path"] and old["feed"] == entry["feed"] and parse_rfc3339(entry["feed_time"]) < parse_rfc3339(old["feed_time"]):
                raise PipelineError(f"{content / entry['path']} is from {entry['feed_time']}, and the one in use is from {old['feed_time']}. Scanners refuse data that goes back")
    return entries


def _engine(version: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        raise PipelineError(f"--min-engine {version!r} is not of the form major.minor.patch") from None


def release(
    content: Path,
    *,
    key: SigningKey | None,
    expires_days: int = DEFAULT_EXPIRES_DAYS,
    min_engine: str = DEFAULT_MIN_ENGINE,
    revoke: list[str] | None = None,
    unrevoke: list[str] | None = None,
    allow_unreviewed: bool = False,
    provaset_bin: str | None = None,
    require_provaset: bool = False,
    accept_unverified_previous: bool = False,
    pending: Path | None = None,
    index_out: Path | None = None,
    bundles: Path | None = None,
    drop_bundles: list[str] | None = None,
    revoke_rows: list[str] | None = None,
    unrevoke_rows: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Rebuild <content>/index.json, sign it and write the signature and the public key file.

    Nothing is written when any detection is a draft, names no reviewer,
    fails the schema or fails the scanner's lint. The checks cover every file
    in <content>/detections, including one whose id is revoked.
    content_version is one more than the version of the index that is being
    replaced, and the revoked list carries over from it: revoke adds ids to
    the list and unrevoke takes ids off it. The signature of that index has to
    verify. Returns a summary.

    A revoked id takes our own detection back. Rows of feeds with the same id
    count again. content/withdrawn.yaml is the reviewed list of what was taken
    back and why: its ids and rows are revoked without being named here, and only
    an entry with "takes_back: id" there withdraws an id as a whole, so that
    nothing is reported under it.

    pending is a directory with an index and signature that were made earlier
    and are not merged yet. Its version counts and its revocations are kept,
    so two runs never sign two indexes with one version.

    index_out writes the finished, unsigned index to that file, the bundles it
    names beside it, and changes nothing in content. No key is needed:
    signing.py signs the file.

    allow_unreviewed lifts the reviewer rule for development. It is refused
    for a key whose id does not start with "dev-". With such a key the scanner
    binary may be missing. With any other key it may not.

    bundles is a directory made by "provaforge bundle". Its files replace all
    bundles in use, when a person has approved its change report in
    content/approvals. With allow_unreviewed the approval may be missing, and
    the index then names nobody. Without bundles those of the index in use
    stay with the approvals they have, except those in drop_bundles.
    revoke_rows and unrevoke_rows change the list of single rows that are
    taken back.
    """
    content = Path(content)
    if key is None and index_out is None:
        raise PipelineError("release needs a signing key, or --index-out to write an unsigned index")
    development = key is not None and key.key_id.startswith(DEV_KEY_PREFIX)
    if allow_unreviewed and not development:
        named = f"key id {key.key_id!r} does not start with {DEV_KEY_PREFIX!r}" if key else "an index for a separate signing step has no key id yet"
        raise PipelineError(f"--allow-unreviewed is for development keys only: {named}")
    revoke = list(dict.fromkeys(revoke or []))
    unrevoke = list(dict.fromkeys(unrevoke or []))
    both = sorted(set(revoke) & set(unrevoke))
    if both:
        raise PipelineError(f"{', '.join(both)}: named by both --revoke and --unrevoke")
    if expires_days < 1:
        raise PipelineError("--expires-days must be at least 1")
    entries, problems, unreviewed = _load_detections(content, allow_unreviewed)
    if allow_unreviewed:
        listed = f"{len(unreviewed)} detections that no person has reviewed: {', '.join(unreviewed)}" if unreviewed else "no unreviewed detection"
        loud_warning(
            f"release: --allow-unreviewed is set, the review gate is OFF. This run covers {listed}. "
            f"The index is signed with development key {key.key_id if key else ''!r}. Never serve it to a scanner outside your own lab."
        )

    binary = find_provaset(provaset_bin)
    if binary is None:
        if require_provaset:
            problems.append("--require-provaset is set and no scanner binary is named")
        elif not development:
            problems.append(f"no scanner binary is named ({config.ENV_PROVASET_BIN} or --provaset-bin). Only a development key may sign detections that no scanner has linted")
        elif entries:
            loud_warning(
                "release: provaset lint and provaset test were SKIPPED because no scanner binary was found. "
                f"Set {config.ENV_PROVASET_BIN}. The index will list detections that only passed schema validation."
            )
    else:
        for entry in entries:
            outcome = run_provaset(binary, content / entry["path"])
            if outcome["status"] != "passed":
                said = next((outcome[c]["output"].strip() for c in ("lint", "test") if outcome[c]["exit_code"] != 0), "")
                problems.append(f"{entry['id']}: provaset lint or test failed: {said[-300:]}")
    if problems:
        raise PipelineError("release refused, nothing was written:\n  " + "\n  ".join(problems))

    keys_dir = content / "keys"
    trusted = []
    for path in sorted(keys_dir.glob("*.json")) if keys_dir.is_dir() else []:
        try:
            document = parse_json(path.read_bytes())
        except ValueError:
            continue
        if not schemas.schema_errors(schemas.PUBLIC_KEY_REF, document):
            trusted.append(document)
    previous = _previous(content, trusted, accept_unverified_previous)
    previous_version, revoked = previous["content_version"], list(previous["revoked"])
    taken_back = {_row_key(row): row for row in previous["revoked_rows"]}
    earlier_indexes = [previous]
    if pending is not None:
        waiting = _previous(Path(pending), trusted, accept_unverified_previous)
        pending_version, pending_revoked = waiting["content_version"], waiting["revoked"]
        if pending_version > previous_version:
            earlier_indexes.append(waiting)
            kept = [i for i in pending_revoked if i not in revoked]
            if kept:
                info(f"release: {', '.join(kept)} is revoked by the pending index and stays revoked")
            restored = [i for i in revoked if i not in pending_revoked and i not in unrevoke]
            if restored:
                info(f"release: the pending index no longer revoked {', '.join(restored)}. This one does, unless --unrevoke is given again")
            previous_version = pending_version
            revoked += kept
            taken_back.update({_row_key(row): row for row in waiting["revoked_rows"]})
    not_revoked = [i for i in unrevoke if i not in revoked]
    if not_revoked:
        raise PipelineError(f"--unrevoke: {', '.join(not_revoked)} is not on the revoked list")
    if unrevoke:
        info(f"release: no longer revoked: {', '.join(unrevoke)}")
    revoked = [i for i in revoked if i not in unrevoke] + [i for i in revoke if i not in revoked]
    reviewed = _taken_back(content)
    still = [e["id"] for e in reviewed if e["takes_back"] != "row" and e["id"] in unrevoke]
    if still:
        raise PipelineError(f"--unrevoke: content/{taxonomy.WITHDRAWN_FILE} still takes {', '.join(still)} back. Remove the entry first")
    revoked += [i for i in dict.fromkeys(e["id"] for e in reviewed if e["takes_back"] != "row") if i not in revoked]
    withdrawn = [{"id": e["id"], "reason": e["reason"]} for e in reviewed if e["takes_back"] == "id"]
    # An id that is reported again is a decision and no accident.
    before = {e["id"] for earlier in earlier_indexes for e in earlier.get("withdrawn", [])}
    lost = sorted(before - {e["id"] for e in withdrawn} - set(unrevoke))
    if lost:
        raise PipelineError(f"{', '.join(lost)} is withdrawn in the index in use, and content/{taxonomy.WITHDRAWN_FILE} has no entry with takes_back: id for it any more. Put the entry back, or name the id with --unrevoke")
    entries = [e for e in entries if e["id"] not in revoked]

    for text in unrevoke_rows or []:
        if taken_back.pop(_row_key(parse_row(text)), None) is None:
            raise PipelineError(f"--unrevoke-row: {text} is not on the list of revoked rows")
    taken_back.update({_row_key(row): row for row in map(parse_row, revoke_rows or [])})
    for entry in reviewed:
        if entry["takes_back"] == "row":
            row = parse_row(f"{entry['id']}/{entry['row']}")
            taken_back[_row_key(row)] = row

    moment = now or utc_now()
    in_use = signing.feed_bundles(previous["bundles"])
    links = _take_links(content, previous, moment)
    for entry in links:
        info(f"release: {entry['records']} {'claims about attacks' if entry['feed'] == attack_notes.FEED else 'links to threat reports'} in {entry['path']}, as of {entry['feed_time']}")
    if any(path.startswith(f"{intel_links.DIRECTORY}/") for path in drop_bundles or []):
        raise PipelineError(f"--drop-bundle: the links to threat reports come from {content / intel_links.PATH}, and our claims from {content / attack_notes.PATH}. Without that file they leave the index")
    unknown = [path for path in drop_bundles or [] if path not in {e["path"] for e in in_use}]
    if unknown:
        raise PipelineError(f"--drop-bundle: {', '.join(unknown)} is not in the index in use")
    if bundles is not None:
        if drop_bundles:
            raise PipelineError("--drop-bundle takes a bundle out of the index in use. With --bundles, leave it out when they are made")
        listed = _take_bundles(bundles, content, previous, unapproved=allow_unreviewed, now=moment)
    else:
        listed = [e for e in in_use if e["path"] not in (drop_bundles or [])]
        _check_in_place(content, listed)
        if left := signing.waiting(content, in_use, previous["content_version"], moment):
            loud_warning(
                f"release: the version data that {left[-1]['approved_by']} approved on {left[-1]['approved_on']} is NOT in this release. Name its directory with --bundles. "
                "After this release it needs a new approval, because an approval holds for the next release only."
            )
    # What the signing step will refuse is refused here already, with the same words.
    unapproved = signing.batch_problems(listed, in_use, content, version=previous["content_version"], required=not (development and allow_unreviewed), dropped=drop_bundles, now=moment)
    if unapproved:
        raise PipelineError("release refused, nothing was written. The version data is not what a person approved:\n  " + "\n  ".join(dict.fromkeys(unapproved)))
    passed_on = _sources(content, listed, Path(bundles) if bundles is not None else None, links=links)
    if listed:
        approvers = sorted({e["batch"]["approved_by"] for e in listed if e.get("batch")})
        said = f"release: {len(listed)} bundles with feed data are in this index. Nobody reviewed their rows one by one: batch review by {', '.join(approvers) or 'nobody'}."
        if development:
            loud_warning(f"{said} The index is signed with development key {key.key_id if key else ''!r}. Never serve it to a scanner outside your own lab.")
        else:
            info(said)

    ahead = [f"{e['path']} ({e['feed_time']})" for e in listed + links if parse_rfc3339(e["feed_time"]) > moment]
    if ahead:
        raise PipelineError(f"the data of {', '.join(ahead)} is from the future. Scanners refuse such a bundle, and one that did not would refuse every correct file after it. Look at the clock of this machine and at the feed")

    if (made := previous.get("generated_at")) and parse_rfc3339(made) > moment:
        raise PipelineError(f"the release in use was made at {made}, and the clock of this machine says {rfc3339(moment)}. An index is never older than the one before it. Set the clock right")

    outdated = _outdated(content, entries, Path(bundles) if bundles is not None else content, listed, set(taken_back))
    if outdated:
        raise PipelineError(
            "release refused, nothing was written. Detections contradict the feeds of the same index. Read the advisory and correct the row, "
            "or take the row of the feed back with --revoke-row:\n  " + "\n  ".join(outdated)
        )

    supported, ended = platforms.load(content), retired.load(content)
    extended = bool(listed or links or taken_back or supported)
    where = Path(bundles) if bundles is not None else content
    takes = {bundle_files.format_of(where, e) for e in listed if e["kind"] == "applies"}
    formats = {bundle_files.format_of(where, e) for e in listed if e["kind"] != "applies"}
    newest = bool(withdrawn) or any(_needs_new_engine(parse_json((content / e["path"]).read_bytes())) for e in entries) or bool(formats - {bundle_files.FORMAT})
    makers = bool(ended) or bundle_makers.FORMAT in formats or any("attacked" in p for p in supported)
    both = bundle_files.BOTH_FORMAT in formats
    about_attacks = bool(links) or any(e["kind"] == attack_lists.KIND for e in listed)
    kernel = any(e["kind"] == "kernel" for e in listed)
    least = MIN_ENGINE_BUILDS if applies_rules.BUILDS in takes else MIN_ENGINE_16 if takes else MIN_ENGINE_15 if kernel else MIN_ENGINE_14 if makers else MIN_ENGINE_13 if about_attacks else MIN_ENGINE_BOTH if both else MIN_ENGINE_12 if newest else MIN_ENGINE_11 if extended else min_engine
    if _engine(min_engine) < _engine(least):
        min_engine = least
    index = {
        "schema_version": "1.6" if takes else "1.5" if kernel else "1.4" if makers else "1.3" if about_attacks else "1.2" if withdrawn else "1.1" if extended else "1.0",
        "content_version": previous_version + 1,
        "generated_at": rfc3339(moment),
        "expires_at": rfc3339(moment + timedelta(days=expires_days)),
        "min_engine": min_engine,
        "entries": entries,
        **({"bundles": listed + links} if listed or links else {}),
        "revoked": sorted(revoked),
        **({"withdrawn": sorted(withdrawn, key=lambda e: e["id"])} if withdrawn else {}),
        **({"revoked_rows": [taken_back[key_] for key_ in sorted(taken_back)]} if taken_back else {}),
        **({"platforms": supported} if supported else {}),
        **({"retired": ended} if ended else {}),
    }
    errors = schemas.schema_errors(schemas.INDEX_REF, index)
    if errors:
        raise PipelineError("the new index fails its schema: " + "; ".join(errors[:3]))
    index_bytes = pretty_json(index)
    if len(index_bytes) > config.MAX_INDEX_BYTES:
        raise PipelineError(f"the index is {len(index_bytes)} bytes, over the cap of {config.MAX_INDEX_BYTES}")

    if index_out is not None:
        for entry in listed:
            write_bytes_atomic(Path(index_out).parent / entry["path"], (where / entry["path"]).read_bytes())
        write_bytes_atomic(Path(index_out), index_bytes)
    else:
        assert key is not None
        signature = signature_document(key, index_bytes)
        public = key.public_document()
        check = check_index(index_bytes, pretty_json(signature), [public])
        if check != "ok":
            raise PipelineError(f"the new index does not pass the scanner's own check: {check}")
        key_path = keys_dir / f"{key.key_id}.json"
        if key_path.is_file():
            if read_json(key_path) != public:
                raise PipelineError(
                    f"{key_path} holds a different public key for key id {key.key_id!r}; use a new key id for a new key"
                )
        else:
            write_bytes_atomic(key_path, pretty_json(public))
        # New files first, then the index that names them, then the files that
        # no index names any more. A reader in between sees a bundle that does
        # not fit its index, refuses it and keeps its last good copy.
        for entry in listed if bundles is not None else []:
            write_bytes_atomic(content / entry["path"], (Path(bundles) / entry["path"]).read_bytes())
        write_signed_index(content, index_bytes, signature)
        for path in sorted({e["path"] for e in in_use} - {e["path"] for e in listed}):
            (content / path).unlink(missing_ok=True)

    info("release: the sources of this release and their terms:" + "".join(f"\n  {line}" for line in passed_on) if passed_on else "release: no data of a source of the register is in this release")
    return {
        "content_version": index["content_version"],
        "generated_at": index["generated_at"],
        "expires_at": index["expires_at"],
        "entries": len(entries),
        "bundles": len(listed),
        "threat_report_links": sum(e["records"] for e in links if e["feed"] != attack_notes.FEED),
        "attack_notes": sum(e["records"] for e in links if e["feed"] == attack_notes.FEED),
        "revoked": index["revoked"],
        "withdrawn": [e["id"] for e in withdrawn],
        "unrevoked": unrevoke,
        "revoked_rows": len(taken_back),
        "unreviewed": [i for i in unreviewed if i not in revoked],
        "key_id": key.key_id if key and index_out is None else None,
        "index_sha256": sha256_hex(index_bytes),
    }
