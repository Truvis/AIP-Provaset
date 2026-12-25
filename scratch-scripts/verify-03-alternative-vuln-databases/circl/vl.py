#!/usr/bin/env python3

from __future__ import annotations

import json
import orjson
import logging
import re
import base64
from collections import defaultdict
from datetime import datetime, timedelta
from itertools import islice
from typing import Any
from collections.abc import Generator, Iterable

from redis import ConnectionPool, Redis
from redis.connection import UnixDomainSocketConnection
from redis.exceptions import RedisError, ResponseError

from .cna_registry import children_for_root, get_cna_roots, parse_root_filter, root_filter_value
from .cwe import (
    SUMMARIES_KEY as CWE_SUMMARIES_KEY,
    entry_type as cwe_entry_type,
    mapping_usage,
    normalize_cwe_id,
    summary as cwe_summary,
)
from .default import get_config, get_socket_path
from .helpers import normalize_credit_name, pick_english_description, vulnerability_storage_key


class VulnerabilityLookup:

    def __init__(self) -> None:
        self.logger = logging.getLogger(f"{self.__class__.__name__}")
        self.logger.setLevel(get_config("generic", "loglevel"))

        self.redis_pool: ConnectionPool = ConnectionPool(
            connection_class=UnixDomainSocketConnection,
            path=get_socket_path("cache"),
            decode_responses=True,
        )

        self.redis_pool_storage: ConnectionPool = ConnectionPool(
            host=get_config("generic", "storage_db_hostname"),
            port=get_config("generic", "storage_db_port"),
            decode_responses=True,
        )

    @property
    def storage(self) -> Redis:  # type: ignore[type-arg]
        return Redis(connection_pool=self.redis_pool_storage)

    @property
    def redis(self) -> Redis:  # type: ignore[type-arg]
        return Redis(connection_pool=self.redis_pool)

    @property
    def redis_client(self) -> Redis:  # type: ignore[type-arg]
        return Redis(
            host=get_config("generic", "storage_db_hostname"),
            port=get_config("generic", "storage_db_port"),
            decode_responses=True,
        )

    def check_redis_up(self) -> bool:
        return self.redis.ping()

    def get_vulnerability_meta(
        self, vulnerability_id: str
    ) -> dict[str, str | dict[str, Any]]:
        _vid = vulnerability_storage_key(vulnerability_id)
        to_return: dict[str, str | dict[str, Any]] = {}
        for meta_name, meta_uuid in self.storage.hgetall(f"{_vid}:meta").items():
            if self.storage.exists(f"{meta_name}:{meta_uuid}"):
                if self.storage.type(f"{meta_name}:{meta_uuid}") == "string":  # type: ignore[no-untyped-call]  # noqa
                    if _meta_str := self.storage.get(f"{meta_name}:{meta_uuid}"):
                        to_return[meta_name] = _meta_str
                elif self.storage.type(f"{meta_name}:{meta_uuid}") == "hash":  # type: ignore[no-untyped-call]  # noqa
                    if _meta_hash := self.storage.hgetall(f"{meta_name}:{meta_uuid}"):
                        to_return[meta_name] = _meta_hash
            else:
                self.logger.warning(f"Unable to find meta {meta_uuid} for {meta_name}")
        return to_return

    def get_linked_vulnerabilities(
        self,
        vulnerability_id: str,
        *,
        page: int | None = None,
        per_page: int | None = None,
    ) -> dict[str, list[tuple[str, dict[str, Any]]]]:
        _vid = vulnerability_storage_key(vulnerability_id)
        to_return: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        # Sort so paginated slices are stable across requests; SMEMBERS is
        # unordered.
        linked = sorted(self.storage.smembers(f"{_vid}:link"))
        if page is not None and per_page is not None and per_page > 0:
            start = max(0, (page - 1) * per_page)
            linked = linked[start : start + per_page]
        for linked_vuln in linked:
            if vuln := self.get_vulnerability(linked_vuln):
                if source := self.get_vulnerability_source(linked_vuln):
                    to_return[source].append((linked_vuln, vuln))
                else:
                    self.logger.warning(f"Unable to find source for {linked_vuln}")
        return to_return

    def get_linked_vulnerabilities_within(
        self, vulnerability_id: str, budget: int
    ) -> tuple[dict[str, list[tuple[str, dict[str, Any]]]], list[str]]:
        """The linked records of a record, as get_linked_vulnerabilities, up to ``budget`` bytes.

        Records linked to Go or Linux kernel CVEs have hundreds of links, 100 to
        340 MB of stored JSON, and reading all of them filled the website's
        workers. Sizes are read first; in the sorted order of
        get_linked_vulnerabilities, a linked record that does not fit in what is
        left is not read. Returns the linked records, grouped by source, and the
        ids of those left out.
        """
        _vid = vulnerability_storage_key(vulnerability_id)
        linked_ids = self.get_linked_ids([_vid]).get(_vid, [])
        sizes = self.get_vulnerabilities_size(linked_ids)
        selected: list[str] = []
        omitted: list[str] = []
        for linked_id in linked_ids:
            cost = sizes.get(linked_id, 0)
            if cost > budget:
                omitted.append(linked_id)
            else:
                budget -= cost
                selected.append(linked_id)

        documents = self.get_vulnerabilities(selected) if selected else {}
        to_return: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        for linked_id in selected:
            if linked_id not in documents:
                continue
            if source := self.get_vulnerability_source(linked_id):
                to_return[source].append((linked_id, documents[linked_id]))
            else:
                self.logger.warning(f"Unable to find source for {linked_id}")
        return to_return, omitted

    def get_linked_ids(self, vulnerability_ids: list[str]) -> dict[str, list[str]]:
        """Linked ids of each record, sorted as get_linked_vulnerabilities sorts
        them, in one pipelined round-trip and without reading the records.

        Returns a mapping of storage key to the storage keys of its linked
        records, empty when it has none: a caller that sizes them before
        reading them must look up the keys the records are stored under.
        """
        _vids = [vulnerability_storage_key(vid) for vid in vulnerability_ids]
        if not _vids:
            return {}
        pipe = self.storage.pipeline(transaction=False)
        for _vid in _vids:
            pipe.smembers(f"{_vid}:link")
        return {
            _vid: sorted({vulnerability_storage_key(member) for member in members})
            for _vid, members in zip(_vids, pipe.execute())
        }

    def count_linked_vulnerabilities(self, vulnerability_id: str) -> int:
        return int(self.storage.scard(f"{vulnerability_storage_key(vulnerability_id)}:link") or 0)

    # ~30 ZSCOREs per uncached call, and this is called inside hot loops
    # (get_linked_vulnerabilities, vuln list builders). Only positive results
    # are cached: caching "not in any source" would poison the key for a vuln
    # that is about to be created (the POST /api/vulnerability handler asks
    # for the current source before writing the index entry).
    _SOURCE_CACHE_TTL = 3600

    def get_vulnerability_source(self, vulnerability_id: str) -> str | None:
        _vid = vulnerability_storage_key(vulnerability_id)
        cache_key = f"vsrc:{_vid}"

        try:
            cached = self.redis.get(cache_key)
        except RedisError:
            cached = None
        if cached:
            return cached

        source: str | None = None
        for src in self.storage.hkeys("last_updates"):
            # Membership is "scored at all", not "scored truthily": these indexes
            # carry a timestamp, but a 0 score is still membership, and reading it
            # as absence drops the source or attributes it to a later index.
            if self.storage.zscore(f"index:{src}", _vid) is not None:
                source = src
                break

        if source:
            try:
                self.redis.setex(cache_key, self._SOURCE_CACHE_TTL, source)
            except RedisError:
                pass

        return source

    def invalidate_vulnerability_source_cache(self, vulnerability_id: str) -> None:
        try:
            self.redis.delete(f"vsrc:{vulnerability_storage_key(vulnerability_id)}")
        except RedisError:
            pass

    def get_vulnerability(
        self, vulnerability_id: str, *, with_meta: bool | None = False
    ) -> dict[str, Any] | None:
        _vid = vulnerability_storage_key(vulnerability_id)
        _vuln = self.storage.get(_vid)
        if not _vuln:
            return None
        vuln = json.loads(_vuln)
        if with_meta:
            if meta := self.get_vulnerability_meta(_vid):
                vuln["vulnerability-lookup:meta"] = meta
        return vuln

    def get_vulnerabilities(
        self, vulnerability_ids: list[str]
    ) -> dict[str, dict[str, Any]]:
        """Batch-fetch vulnerabilities in a single MGET round-trip.

        Returns a mapping of lowercase vulnerability ID to its JSON document,
        omitting IDs not found in storage and values that do not decode to a
        JSON object: one corrupt record must not fail the whole batch.
        """
        _vids = [vid.lower() for vid in vulnerability_ids]
        if not _vids:
            return {}
        values = self.storage.mget(_vids)
        documents: dict[str, dict[str, Any]] = {}
        for vid, value in zip(_vids, values):
            if not value:
                continue
            try:
                document = json.loads(value)
            except ValueError:
                self.logger.warning(f"Skipping undecodable stored document for {vid}")
                continue
            if not isinstance(document, dict):
                self.logger.warning(f"Skipping non-object stored document for {vid}")
                continue
            documents[vid] = document
        return documents

    def get_vulnerabilities_size(self, vulnerability_ids: list[str]) -> dict[str, int]:
        """Stored size in bytes of each record, in one pipelined round-trip.

        Returns a mapping of lowercase vulnerability ID to the length of its
        stored JSON, 0 for a missing key or a key that is not a string, so a
        caller can bound what it reads before reading it.
        """
        _vids = [vid.lower() for vid in vulnerability_ids]
        if not _vids:
            return {}
        pipe = self.storage.pipeline(transaction=False)
        for _vid in _vids:
            pipe.strlen(_vid)
        # A key of another type answers WRONGTYPE: it holds no document either.
        sizes = pipe.execute(raise_on_error=False)
        return {
            _vid: size if isinstance(size, int) else 0
            for _vid, size in zip(_vids, sizes)
        }

    def get_vulnerabilities_meta(
        self, vulnerability_ids: list[str]
    ) -> dict[str, dict[str, str | dict[str, Any]]]:
        """Batch variant of :meth:`get_vulnerability_meta`.

        Returns a mapping of storage key to the record's metadata, omitting
        records without any. Three pipelined round-trips whatever the number
        of ids, where the single-record reader costs four per meta entry: a
        bulk endpoint that looped over it would issue hundreds of them.
        """
        _vids = [vulnerability_storage_key(vid) for vid in vulnerability_ids]
        if not _vids:
            return {}
        pipe = self.storage.pipeline(transaction=False)
        for _vid in _vids:
            pipe.hgetall(f"{_vid}:meta")
        meta_maps = pipe.execute()

        # (storage key, meta name, meta key) for every entry of every record.
        entries: list[tuple[str, str, str]] = [
            (_vid, meta_name, f"{meta_name}:{meta_uuid}")
            for _vid, meta_map in zip(_vids, meta_maps)
            for meta_name, meta_uuid in meta_map.items()
        ]
        if not entries:
            return {}
        pipe = self.storage.pipeline(transaction=False)
        for _, _, meta_key in entries:
            pipe.type(meta_key)
        types = pipe.execute()

        # TYPE answers "none" for a missing key, which is the EXISTS check
        # of the single-record reader folded into the same round-trip.
        pipe = self.storage.pipeline(transaction=False)
        readable: list[tuple[str, str]] = []
        for (_vid, meta_name, meta_key), meta_type in zip(entries, types):
            if meta_type == "string":
                pipe.get(meta_key)
            elif meta_type == "hash":
                pipe.hgetall(meta_key)
            else:
                if meta_type == "none":
                    self.logger.warning(f"Unable to find meta {meta_key} for {_vid}")
                continue
            readable.append((_vid, meta_name))
        values = pipe.execute() if readable else []

        to_return: dict[str, dict[str, str | dict[str, Any]]] = defaultdict(dict)
        for (_vid, meta_name), value in zip(readable, values):
            if value:
                to_return[_vid][meta_name] = value
        return dict(to_return)

    def get_sources(self) -> set[str]:
        last_updates = self.storage.hgetall("last_updates")
        return {name for name in last_updates.keys()}

    def del_source(self, source: str) -> int:
        return self.storage.hdel("last_updates", source)

    def get_info(self) -> dict[str, Any]:
        last_updates = self.storage.hgetall("last_updates")

        sizes = {
            name: self.storage.zcard(f"index:{name}") for name in last_updates.keys()
        }
        sizes["total"] = self.storage.zcard("index")

        return {"last_updates": last_updates, "db_sizes": sizes}

    def get_legacy_vuln_id_count(self, source: str) -> int:
        """Number of records of a pulled GNA feed still published with the
        identifier only in ``cveMetadata.vulnId``, the placement GCVE-BCP-05
        replaced with the ``x_gcve`` advisory entry.

        The gcve_vl feeder maintains the set on every pull, so the count
        follows the publisher: it drops to zero once the GNA has migrated
        and re-published. Zero for sources that are not pulled.
        """
        return int(self.storage.scard(f"gcve_vl:legacy_vulnid:{source}") or 0)

    @staticmethod
    def _index_key(source: str | None, date_sort: str = "") -> str:
        """The sorted set a source's entries are ordered in for ``date_sort``.

        The one place the shape is written: ``updated`` is the bare
        ``index:{source}``, not ``index:{source}:updated`` -- a mistake worth
        making only once. ``source`` is ``None`` for the cross-source index.
        """
        key = f"index:{source}" if source else "index"
        if date_sort in ("published", "reserved", "cvss"):
            key = f"{key}:{date_sort}"
        return key

    def get_source_size(self, source: str, date_sort: str = "") -> int:
        """Number of indexed entries for ``source``, matching ``get_last``'s key choice.

        Use this to drive per-source pagination so the count and the page
        contents come from the same sorted set.
        """
        return int(self.storage.zcard(self._index_key(source, date_sort)) or 0)

    def get_last_ids(
        self,
        source: str | None = None,
        date_sort: str = "",
        order: str = "desc",
        date_since: datetime | None = None,
        number: int | None = 30,
        page: int | None = None,
    ) -> list[str]:
        """The page of vulnerability ids ``get_last`` would return, without
        fetching the documents: a single sorted-set range call.

        Same parameters as ``get_last``. Use it when only the ids are needed,
        or when the documents are better fetched in one batch afterwards
        (``get_vulnerabilities``).
        """
        key = self._index_key(source, date_sort)

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        min_score: float = float("-inf")
        max_score: float = float("inf")

        # Apply date filtering if provided
        if date_since is not None:
            min_score = date_since.timestamp()

        if order == "asc":
            vuln_ids = self.storage.zrangebyscore(
                key, min_score, max_score, start=start, num=number
            )
        else:  # default to "desc"
            vuln_ids = self.storage.zrevrangebyscore(
                key, max_score, min_score, start=start, num=number
            )
        return list(vuln_ids)

    def get_last(
        self,
        source: str | None = None,
        date_sort: str = "",
        order: str = "desc",
        date_since: datetime | None = None,
        number: int | None = 30,
        page: int | None = None,
        *,
        with_meta: bool = False,
    ) -> list[tuple[str, dict[str, Any]]]:
        """
        Retrieve vulnerabilities with optional sorting, ordering, pagination, and date filtering.

        :param source: Optional source filter to narrow the results.
        :param date_sort: Field to sort by ("" | "published" | "reserved" | "cvss").
                          "cvss" sorts by CVSS base score instead of a date. Defaults to "".
        :param order: "asc" for ascending, "desc" for descending. Defaults to "desc".
        :param number: Number of results per page (default is 30).
        :param page: Page number for pagination (default is 1).
        :param date_since: Optional datetime to filter results updated since this date.
        :param with_meta: If True, include metadata for each vulnerability.
        :return: A list of tuples containing the vulnerability ID and its data.
        """
        to_return = []
        for vuln_id in self.get_last_ids(
            source, date_sort, order, date_since, number, page
        ):
            if vuln := self.get_vulnerability(vuln_id, with_meta=with_meta):
                to_return.append((vuln_id, vuln))
        return to_return

    # ZSCOREs per round trip. Read-only, so no MULTI/EXEC around a batch.
    _SCORE_BATCH_SIZE = 1000

    def _iter_zscores(
        self, checks: Iterable[tuple[str, str]]
    ) -> Generator[tuple[str, str, float | None]]:
        """Read index scores without queuing the entire search in one pipeline.

        Keep the input order, including missing scores, so callers retain their
        existing filtering and sort semantics. Candidate lists and final sorting
        still scale with the number of matches; only the pipeline is bounded.
        """
        pending = iter(checks)
        while batch := list(islice(pending, self._SCORE_BATCH_SIZE)):
            pipe = self.storage.pipeline(transaction=False)
            for key, member in batch:
                pipe.zscore(key, member)
            scores = pipe.execute()
            for (key, member), score in zip(batch, scores):
                yield key, member, score

    def _indexed_in_any(self, ids: list[str], sources: list[str]) -> set[str]:
        """The ids present in at least one ``index:{source}`` of ``sources``.

        One ZMSCORE per source for each batch of _SCORE_BATCH_SIZE ids, so the
        replies held at once stay bounded whatever the number of ids.
        """
        found: set[str] = set()
        for start in range(0, len(ids), self._SCORE_BATCH_SIZE):
            batch = ids[start : start + self._SCORE_BATCH_SIZE]
            pipe = self.storage.pipeline(transaction=False)
            for source in sources:
                pipe.zmscore(f"index:{source}", batch)  # type: ignore[no-untyped-call]
            for scores in pipe.execute():
                found.update(vid for vid, score in zip(batch, scores) if score is not None)
        return found

    def _score_index_key(self, source: str, date_sort: str) -> str:
        """``_index_key``, except for a source with no published index at all.

        The records of such a source carry no publication date (Debian ELTS, the
        Debian Security Tracker): sorted by their updated index, they are found by a
        search sorted by publication date instead of being left out of it.
        """
        key = self._index_key(source, date_sort)
        if date_sort == "published" and not self.storage.zcard(key):
            return self._index_key(source)
        return key

    def _score_candidates(
        self, candidates: Iterable[tuple[str, str]], date_sort: str
    ) -> list[tuple[float, str, str]]:
        """``(score, source, vuln_id)`` of each ``(source, vuln_id)`` found in its date index.

        The scoring step shared by the vendor, product, assigner and CVSS
        searches: in input order, in batches of _SCORE_BATCH_SIZE, a candidate
        missing from its source's index left out.
        """
        index_keys: dict[str, str] = {}
        scored: list[tuple[float, str, str]] = []
        pending = iter(candidates)
        while batch := list(islice(pending, self._SCORE_BATCH_SIZE)):
            pipe = self.storage.pipeline(transaction=False)
            for source, vuln_id in batch:
                if source not in index_keys:
                    index_keys[source] = self._score_index_key(source, date_sort)
                pipe.zscore(index_keys[source], vuln_id)
            for (source, vuln_id), score in zip(batch, pipe.execute()):
                if score is not None:
                    scored.append((float(score), source, vuln_id))
        return scored

    def _fetch_page(
        self, page: list[tuple[float, str, str]]
    ) -> dict[str, list[tuple[str, dict[str, Any]]]]:
        """The records of a page of ``(score, source, vuln_id)``, grouped by source.

        One MGET for the page; an id it does not find (stored under another
        spelling, as a GCVE-0 alias of a CVE) is looked up by get_vulnerability,
        which resolves it. A missing or undecodable record is logged and left
        out rather than failing the search.
        """
        documents = self.get_vulnerabilities([vuln_id for _, _, vuln_id in page])
        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
        for _, source, vuln_id in page:
            vuln = documents.get(vuln_id.lower())
            if vuln is None:
                try:
                    vuln = self.get_vulnerability(vuln_id)
                except ValueError:
                    vuln = None
            if vuln:
                results[source].append((vuln_id, vuln))
            else:
                self.logger.warning(f"Unable to fetch vulnerability {vuln_id}")
        return results

    def _filter_by_cvss(
        self,
        scored_vulns: list[tuple[float, str, str]],
        cvss_min: float | None,
        cvss_max: float | None,
    ) -> list[tuple[float, str, str]]:
        """Keep only the ``(sort_score, source, vuln_id)`` entries whose CVSS
        base score (from ``index:{source}:cvss``) falls within the bounds.

        No-op when neither bound is set. Entries without an indexed CVSS score
        are dropped when a bound is set — an unspecified severity cannot match
        a severity filter.
        """
        if cvss_min is None and cvss_max is None:
            return scored_vulns
        low = cvss_min if cvss_min is not None else 0.0
        high = cvss_max if cvss_max is not None else 10.0
        cvss_scores = self._iter_zscores(
            (f"index:{source}:cvss", vuln_id) for _, source, vuln_id in scored_vulns
        )
        return [
            entry
            for entry, (_, _, cvss_score) in zip(scored_vulns, cvss_scores)
            if cvss_score is not None and low <= float(cvss_score) <= high
        ]

    def get_vulnerabilities_by_cvss(
        self,
        sources: list[str] | None = None,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
        date_sort: str = "updated",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
    ) -> dict[str, Any]:
        """
        Browse vulnerabilities purely by CVSS base-score range (no vendor /
        product / assigner criterion): the candidates come straight from the
        per-source ``index:{source}:cvss`` zsets, then are sorted and
        paginated like the other search fetchers.

        Returns:
            {
                "results": dict[str, list[tuple[str, dict[str, Any]]]],
                "total_count": int,
                "page_size": int,
                "page": int
            }
        """
        if not sources:
            sources = ["cvelistv5"]

        if date_sort not in ["reserved", "published", "updated"]:
            date_sort = "updated"

        if order not in ["desc", "asc"]:
            order = "desc"

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        low = cvss_min if cvss_min is not None else 0.0
        high = cvss_max if cvss_max is not None else 10.0

        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        # Step 1: matching ids per source from the cvss index
        pipe = self.storage.pipeline(transaction=False)
        for source in sources:
            pipe.zrangebyscore(f"index:{source}:cvss", low, high)
        per_source_ids = pipe.execute()

        scored_vulns = self._score_candidates(
            (
                (source, str(vuln_id))
                for source, vuln_ids in zip(sources, per_source_ids)
                for vuln_id in vuln_ids
            ),
            date_sort,
        )

        # Step 4: sort by date score
        scored_vulns.sort(key=lambda x: x[0], reverse=order == "desc")

        # Step 5: total count before pagination
        total_count = len(scored_vulns)

        # Step 6: apply pagination
        paginated = scored_vulns[start:end]

        # Step 7: fetch the records of the page
        results = self._fetch_page(paginated)

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def browse_vulnerabilities(
        self,
        sources: list[str] | None = None,
        date_sort: str = "updated",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
    ) -> dict[str, Any]:
        """
        Browse a source's vulnerabilities with no criterion at all: the page
        comes straight off the per-source date index, in the shape the other
        search fetchers return.

        Unlike :meth:`get_vulnerabilities_by_cvss` this reads the index the
        results are sorted by, so entries carrying no CVSS score are included
        -- half the point of an unfiltered browse.

        Returns:
            {
                "results": dict[str, list[tuple[str, dict[str, Any]]]],
                "total_count": int,
                "page_size": int,
                "page": int
            }
        """
        if not sources:
            sources = ["cvelistv5"]

        if date_sort not in ["reserved", "published", "updated", "cvss"]:
            date_sort = "updated"

        if order not in ["desc", "asc"]:
            order = "desc"

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        pipe = self.storage.pipeline(transaction=False)
        for source in sources:
            pipe.zcard(self._index_key(source, date_sort))
        total_count = sum(int(size or 0) for size in pipe.execute())

        if len(sources) == 1:
            # The common case, and the one that has to stay cheap: a single
            # index pages server-side, so the depth of the page costs nothing
            # to us.
            page_ids = self.get_last_ids(
                source=sources[0],
                date_sort=date_sort,
                order=order,
                number=number,
                page=page,
            )
            ordered = [(sources[0], str(vuln_id)) for vuln_id in page_ids]
        else:
            # Several indexes have to be merged before they can be sliced, so
            # each one has to give up everything down to the end of the page.
            # Bounded by ``page * number`` per source: fine for the first pages
            # anyone actually reads, and the reason deep multi-source paging is
            # not offered anywhere in the UI.
            pipe = self.storage.pipeline(transaction=False)
            for source in sources:
                key = self._index_key(source, date_sort)
                if order == "asc":
                    pipe.zrange(key, 0, end - 1, withscores=True)
                else:
                    pipe.zrevrange(key, 0, end - 1, withscores=True)
            scored: list[tuple[float, str, str]] = []
            for source, head in zip(sources, pipe.execute()):
                scored.extend(
                    (float(score), source, str(vuln_id)) for vuln_id, score in head
                )
            scored.sort(key=lambda item: item[0], reverse=order == "desc")
            ordered = [(source, vuln_id) for _, source, vuln_id in scored[start:end]]

        documents = self.get_vulnerabilities([vuln_id for _, vuln_id in ordered])
        for source, vuln_id in ordered:
            if document := documents.get(vuln_id.lower()):
                results[source].append((vuln_id, document))
            else:
                self.logger.warning(f"Unable to fetch vulnerability {vuln_id}")

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def get_vendor_product_vulnerabilities_since(
        self,
        vendor: str,
        product: str,
        sources: list[str],
        date_since: datetime | None = None,
        number: int | None = 30,
        page: int | None = None,
    ) -> dict[str, list[tuple[str, dict[str, Any]]]]:
        """
        Get vulnerabilities for a given vendor and product, limited to specific sources and updated since a given date.
        """
        _v = vendor.strip().lower()
        _p = product.strip().lower()
        product_key = f"{_v}:{_p}:vulnerabilities"

        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec"]

        if date_since is None:
            date_since = datetime.now() - timedelta(days=1)
        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        date_since_ts = date_since.timestamp()
        now_ts = datetime.now().timestamp()

        to_return: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        # Step 1: Pipeline ZREVRANGEBYSCORE index:<source>
        pipe = self.storage.pipeline(transaction=False)
        for source in sources:
            pipe.zrevrangebyscore(f"index:{source}", max=now_ts, min=date_since_ts)
        source_results = pipe.execute()

        # Step 2: Pipeline SISMEMBER for vendor/product check
        pipe = self.storage.pipeline(transaction=False)
        flat_vuln_list: list[tuple[str, str]] = []
        for source, vuln_ids in zip(sources, source_results):
            for vuln_id in vuln_ids:
                flat_vuln_list.append((source, vuln_id))
                try:
                    pipe.sismember(product_key, vuln_id.lower())
                except ResponseError:
                    continue

        try:
            membership_flags = pipe.execute()
        except ResponseError:
            # from sismember
            return {}
        except RedisError:
            # self.logger.warning(f"Redis pipeline execution failed: {e}")
            return {}

        # Step 3: Build filtered list
        matching_vulns: list[tuple[str, str]] = []
        for (source, vuln_id), is_member in zip(flat_vuln_list, membership_flags):
            if is_member:
                matching_vulns.append((source, vuln_id.lower()))

        # Step 4: Apply pagination
        paginated = matching_vulns[start : start + number]

        # Step 5: Fetch vulnerability content
        # pipe = self.storage.pipeline()
        # for _, vuln_id in paginated:
        #     pipe.get(vuln_id)
        # vuln_raw_data = pipe.execute()

        # for (source, vuln_id), raw in zip(paginated, vuln_raw_data):
        #     if vuln := self.get_vulnerability(vuln_id):
        #         to_return[source].append((vuln_id, vuln))

        for source, vuln_id in paginated:
            if vuln := self.get_vulnerability(vuln_id):
                to_return[source].append((vuln_id, vuln))

        return to_return

    def get_all(
        self, source: str = "", /, with_meta: bool = False
    ) -> Generator[dict[str, Any]]:
        """This method will scan a complete source and yield the vulnerabilities.
        It is up to the caller to handle the yielded entries as it will be a lot."""
        if source:
            key = f"index:{source}"
        else:
            key = "index"
        for vuln_id, _ in self.storage.zscan_iter(key):
            if vuln := self.get_vulnerability(vuln_id, with_meta=with_meta):
                yield vuln

    def get_all_ids(
        self, source: str = "cvelistv5", /, with_meta: bool = False
    ) -> Generator[str]:
        """This method will scan a complete source and yield the vulnerabilities ids."""
        if source:
            key = f"index:{source}"
        else:
            key = "index"
        for vuln_id, _ in self.storage.zscan_iter(key):
            yield vuln_id.upper()

    def get_vendors(self) -> set[str]:
        return self.storage.smembers("vendors")

    def get_assigners(self) -> set[str]:
        """
        Return the set of all assigners stored in the backend.
        """
        return self.storage.smembers("assigners")

    # Server-side aggregates for ``root:<name>`` filters are cached briefly
    # so repeated searches don't re-union the per-CNA sets on every request.
    ROOT_AGGREGATE_TTL = 60

    def _assigner_vulnerabilities_key(self, assigner: str) -> str | None:
        """Resolve a CNA or ``root:<name>`` filter to a storage key holding
        the matching vulnerability IDs.

        For a plain CNA this is the canonical per-CNA set. For a root filter
        the children sets are SUNIONSTOREd server-side into a short-lived
        aggregate key, so intersections with vendor/product sets stay in
        Kvrocks instead of shipping full sets to the client. Root membership
        is computed from the canonical per-CNA sets, making the filter
        complete for historical records. Returns None when a root filter
        matches no known CNA.
        """
        root_name = parse_root_filter(assigner)
        if root_name is None:
            return f"assigner:{assigner.strip().lower()}:vulnerabilities"
        children = children_for_root(root_name)
        if not children:
            return None
        aggregate_key = f"root_assigner:{root_name.lower()}:vulnerabilities"
        keys = [f"assigner:{child.strip().lower()}:vulnerabilities" for child in children]
        # The one storage transaction of this class, so the aggregate always has its TTL.
        # Reads pipeline with transaction=False: Kvrocks runs EXEC exclusively,
        # every other client waiting until it ends.
        pipeline = self.storage.pipeline()
        pipeline.sunionstore(aggregate_key, keys)
        pipeline.expire(aggregate_key, self.ROOT_AGGREGATE_TTL)
        pipeline.execute()
        return aggregate_key

    def _get_assigner_vulnerability_ids(self, assigner: str) -> set[str]:
        """Resolve a CNA or a ``root:<name>`` meta-field to vulnerability IDs."""
        key = self._assigner_vulnerabilities_key(assigner)
        return self.storage.smembers(key) if key else set()

    # Latest vulnerabilities per CNA root group are computed from Kvrocks
    # (self.storage) but memoized in the Redis cache layer (self.redis) so
    # the index page does not rebuild the root aggregates on every load.
    CNA_ROOT_RECENT_CACHE_KEY = "cna_roots:recent_vulnerabilities"
    CNA_ROOT_RECENT_CACHE_TTL = 300
    # Below this cardinality scoring every member of the aggregate is cheaper
    # than scanning the recency index for members.
    CNA_ROOT_SCORE_ALL_THRESHOLD = 25000
    # Bound the recency-index scan for very large groups.
    CNA_ROOT_SCAN_CAP = 5000

    @staticmethod
    def get_document_title(document: dict[str, Any]) -> str:
        """Return the best short title of a stored document across supported formats.

        CVE5: the CNA-provided title, falling back to an English description
        (``eng``/``en``/``en-US``, matching the detail page's preference),
        then to the first description. CSAF: the advisory title. Malformed
        structures yield "" rather than raising, so one bad record costs one
        blank subtitle on a list page, not the page.
        """
        if not isinstance(document, dict):
            return ""
        containers = document.get("containers")
        cna = containers.get("cna") if isinstance(containers, dict) else None
        if isinstance(cna, dict):
            if title := cna.get("title"):
                return str(title).strip()
            descriptions = cna.get("descriptions") or []
            value = pick_english_description(descriptions)
            if value is None and isinstance(descriptions, list):
                value = next(
                    (
                        description["value"]
                        for description in descriptions
                        if isinstance(description, dict) and description.get("value")
                    ),
                    None,
                )
            if value:
                return str(value).strip()
        csaf_document = document.get("document")
        if isinstance(csaf_document, dict) and csaf_document.get("title"):
            return str(csaf_document["title"]).strip()
        return ""

    # Titles are denormalized into the Redis cache so list pages (credits,
    # CNA roots) never re-fetch complete documents — CSAF advisories can be
    # multi-megabyte — just to render a subtitle. Empty results are cached
    # too: a titleless record would otherwise cost a full document fetch on
    # every hit. TTL-only freshness — a re-imported title showing up to an
    # hour late is acceptable for list subtitles.
    _TITLE_CACHE_TTL = 3600

    def get_vulnerability_titles(self, vulnerability_ids: list[str]) -> dict[str, str]:
        """Batch-resolve display titles, memoized per ID in the Redis cache.

        Returns a mapping of lowercase vulnerability ID to a title bounded at
        255 characters (description fallbacks can be whole paragraphs), ""
        when the document is missing or has none.
        """
        _vids = [vid.lower() for vid in vulnerability_ids]
        if not _vids:
            return {}
        try:
            cached = self.redis.mget([f"vtitle:{vid}" for vid in _vids])
        except RedisError:
            cached = [None] * len(_vids)
        titles: dict[str, str] = {}
        misses: list[str] = []
        for vid, value in zip(_vids, cached):
            if value is None:
                misses.append(vid)
            else:
                titles[vid] = value
        if misses:
            documents = self.get_vulnerabilities(misses)
            resolved = {vid: self.get_document_title(documents.get(vid, {}))[:255] for vid in misses}
            titles.update(resolved)
            try:
                pipeline = self.redis.pipeline()
                for vid, title in resolved.items():
                    pipeline.setex(f"vtitle:{vid}", self._TITLE_CACHE_TTL, title)
                pipeline.execute()
            except RedisError:
                pass
        return titles

    def get_last_per_cna_root(self, number: int = 10) -> dict[str, list[dict[str, Any]]]:
        """Return the most recently published vulnerabilities for each CNA root group.

        The result maps a root short name to entries of the form
        ``{"id": <vulnerability id>, "published": <timestamp>, "title": <str>}``,
        most recent first, in the catalogue order of the roots.
        """
        cache_key = f"{self.CNA_ROOT_RECENT_CACHE_KEY}:{number}"
        if cached := self.redis.get(cache_key):
            return dict(json.loads(cached))

        index_key = "index:cvelistv5:published"
        results: dict[str, list[dict[str, Any]]] = {}
        for root in get_cna_roots():
            aggregate_key = self._assigner_vulnerabilities_key(root_filter_value(root))
            if aggregate_key is None:
                continue
            cardinality = self.storage.scard(aggregate_key)
            if not cardinality:
                continue
            entries: list[tuple[str, float]] = []
            if cardinality <= self.CNA_ROOT_SCORE_ALL_THRESHOLD:
                members = list(self.storage.smembers(aggregate_key))
                pipeline = self.storage.pipeline(transaction=False)
                for member in members:
                    pipeline.zscore(index_key, member)
                scored = [(member, score) for member, score in zip(members, pipeline.execute()) if score is not None]
                scored.sort(key=lambda item: item[1], reverse=True)
                entries = scored[:number]
            else:
                offset = 0
                while len(entries) < number and offset < self.CNA_ROOT_SCAN_CAP:
                    chunk = self.storage.zrevrange(index_key, offset, offset + 499, withscores=True)
                    if not chunk:
                        break
                    pipeline = self.storage.pipeline(transaction=False)
                    for vuln_id, _ in chunk:
                        pipeline.sismember(aggregate_key, vuln_id)
                    for (vuln_id, score), is_member in zip(chunk, pipeline.execute()):
                        if is_member:
                            entries.append((vuln_id, score))
                            if len(entries) >= number:
                                break
                    offset += 500
            if entries:
                results[root] = [{"id": vuln_id, "published": score} for vuln_id, score in entries]

        # One batched fetch for the titles of every listed entry, cached along
        # with the ids so rendering the lists needs no per-document lookups.
        documents = self.get_vulnerabilities([entry["id"] for root_entries in results.values() for entry in root_entries])
        for root_entries in results.values():
            for entry in root_entries:
                if title := self.get_document_title(documents.get(entry["id"].lower(), {})):
                    # Bound the cached payload: description fallbacks can be long.
                    entry["title"] = title[:255]

        self.redis.set(cache_key, json.dumps(results), ex=self.CNA_ROOT_RECENT_CACHE_TTL)
        return results

    # Latest publications per source, memoized per source in the Redis cache
    # layer: the dashboard's GNAs and Other sources tabs list a handful of
    # entries for every feed this instance imports, and the set of feeds
    # changes far less often than the page is served.
    SOURCE_RECENT_CACHE_KEY = "source:recent_vulnerabilities"
    SOURCE_RECENT_CACHE_TTL = 300

    def get_last_per_source(self, sources: Iterable[str], number: int = 5) -> dict[str, list[dict[str, Any]]]:
        """Return the most recently published vulnerabilities for each source.

        ``sources`` are index source names (``gna-<id>``, ``github``, ...).
        The result maps each source that has entries to a list of
        ``{"id": <vulnerability id>, "published": <timestamp>, "title": <str>}``,
        most recent first, in the order the sources were given; sources with no
        indexed entry are absent.
        """
        source_list = list(dict.fromkeys(sources))
        if not source_list:
            return {}

        def cache_key(source: str) -> str:
            return f"{self.SOURCE_RECENT_CACHE_KEY}:{number}:{source}"

        try:
            cached = self.redis.mget([cache_key(source) for source in source_list])
        except RedisError:
            cached = [None] * len(source_list)

        results: dict[str, list[dict[str, Any]]] = {}
        misses: list[str] = []
        for source, payload in zip(source_list, cached):
            if payload is None:
                misses.append(source)
            else:
                results[source] = json.loads(payload)

        if misses:
            pipeline = self.storage.pipeline(transaction=False)
            for source in misses:
                # Publication order, falling back to the modification index: a
                # feed whose records carry no publication date would otherwise
                # list nothing at all.
                pipeline.zrevrange(f"index:{source}:published", 0, number - 1, withscores=True)
                pipeline.zrevrange(f"index:{source}", 0, number - 1, withscores=True)
            ranges = pipeline.execute()
            fetched = {
                source: [{"id": vuln_id, "published": score} for vuln_id, score in (published or updated)]
                for source, published, updated in zip(misses, ranges[::2], ranges[1::2])
            }
            titles = self.get_vulnerability_titles([entry["id"] for entries in fetched.values() for entry in entries])
            for entries in fetched.values():
                for entry in entries:
                    if title := titles.get(entry["id"].lower()):
                        entry["title"] = title
            try:
                pipeline = self.redis.pipeline()
                for source, entries in fetched.items():
                    pipeline.setex(cache_key(source), self.SOURCE_RECENT_CACHE_TTL, json.dumps(entries))
                pipeline.execute()
            except RedisError:
                pass
            results.update(fetched)

        return {source: results[source] for source in source_list if results.get(source)}

    def get_vendor_products(self, vendor: str) -> set[str]:
        _v = vendor.strip().lower()
        return self.storage.smembers(f"{_v}:products")

    @staticmethod
    def _filter_last_changes(
        names: Iterable[str],
        last_changes: dict[str, float],
        q: str,
        since: float | None,
        page: int,
        per_page: int,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Merge a name set with its last-change zset scores, filter, sort and paginate.

        Entries are sorted by most recent change first; entries without a
        recorded timestamp come last with a None last_change. A ``since``
        filter excludes them, as they cannot match a time filter.
        """
        entries: list[dict[str, Any]] = []
        for name in names:
            if q and q not in name:
                continue
            ts = last_changes.get(name)
            if since is not None and (ts is None or ts < since):
                continue
            entries.append({"name": name, "last_change": ts})
        entries.sort(
            key=lambda e: (
                e["last_change"] is None,
                -(e["last_change"] or 0),
                e["name"],
            )
        )
        total = len(entries)
        start = (page - 1) * per_page
        return total, entries[start : start + per_page]

    def get_vendors_with_last_change(
        self,
        q: str = "",
        since: float | None = None,
        page: int = 1,
        per_page: int = 100,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Return vendors enriched with the timestamp of their most recent
        vulnerability change."""
        last_changes: dict[str, float] = dict(
            self.storage.zrange("vendors:updated", 0, -1, withscores=True)
        )
        return self._filter_last_changes(
            self.get_vendors(), last_changes, q, since, page, per_page
        )

    def get_vendor_products_with_last_change(
        self,
        vendor: str,
        q: str = "",
        since: float | None = None,
        page: int = 1,
        per_page: int = 100,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Return the products of a vendor enriched with the timestamp of
        their most recent vulnerability change."""
        _v = vendor.strip().lower()
        last_changes: dict[str, float] = dict(
            self.storage.zrange(f"{_v}:products:updated", 0, -1, withscores=True)
        )
        return self._filter_last_changes(
            self.get_vendor_products(_v), last_changes, q, since, page, per_page
        )

    def get_vendor_vulnerabilities(
        self,
        vendor: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
        date_sort: str = "updated",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
    ) -> dict[str, Any]:
        """
        Get vulnerabilities for a given vendor,
        optionally filtered by assigner, limited to specific sources and paginated.
        Sorted by latest updated timestamp (from zset score).
        ``cvss_min`` / ``cvss_max`` restrict the results to entries whose
        indexed CVSS base score falls within the bounds.

        Returns:
            {
                "results": dict[str, list[tuple[str, dict[str, Any]]]],
                "total_count": int,
                "page_size": int,
                "page": int
            }
        """
        _v = vendor.strip().lower()
        vendor_key = f"{_v}:vulnerabilities"

        if date_sort not in ["reserved", "published", "updated"]:
            date_sort = "updated"

        if order not in ["desc", "asc"]:
            order = "desc"

        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec", "nvd", "fkie_nvd"]

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        # Step 1: fetch all vuln_ids for the vendor
        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            # Intersect vendor and assigner sets directly in Kvrocks
            vuln_ids = list(self.storage.sinter(vendor_key, assigner_key)) if assigner_key else []
        else:
            vuln_ids = list(self.storage.smembers(vendor_key))

        if not vuln_ids:
            return {"results": {}, "total_count": 0, "page_size": number, "page": page}

        scored_vulns = self._score_candidates(
            (
                (source, str(vuln_id))
                for vuln_id in vuln_ids
                for source in sources
            ),
            date_sort,
        )

        # Step 3b: CVSS score filter (no-op when no bound is set)
        scored_vulns = self._filter_by_cvss(scored_vulns, cvss_min, cvss_max)

        # Step 4: sort by score (latest first)
        scored_vulns.sort(key=lambda x: x[0], reverse=order == "desc")

        # Step 5: total count before pagination
        total_count = len(scored_vulns)

        # Step 6: apply pagination
        paginated = scored_vulns[start:end]

        # Step 7: fetch the records of the page
        results = self._fetch_page(paginated)

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def get_product_vulnerabilities(
        self,
        product: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
        date_sort: str = "updated",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
    ) -> dict[str, Any]:
        """
        Get vulnerabilities for a given product (across all vendors),
        optionally filtered by assigner, limited to specific sources and paginated.
        ``cvss_min`` / ``cvss_max`` restrict the results to entries whose
        indexed CVSS base score falls within the bounds.

        Returns same structure as `get_vendor_product_vulnerabilities`.
        """
        _p = product.strip().lower()
        product_key = f"product:{_p}:vulnerabilities"

        if date_sort not in ["reserved", "published", "updated"]:
            date_sort = "updated"

        if order not in ["desc", "asc"]:
            order = "desc"

        if not sources:
            sources = ["cvelistv5"]

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        # Step 1: fetch all vuln_ids for the product
        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            # Intersect product and assigner sets directly in Kvrocks
            vuln_ids = list(self.storage.sinter(product_key, assigner_key)) if assigner_key else []
        else:
            vuln_ids = list(self.storage.smembers(product_key))

        if not vuln_ids:
            return {"results": {}, "total_count": 0, "page_size": number, "page": page}

        scored_vulns = self._score_candidates(
            (
                (source, str(vuln_id))
                for vuln_id in vuln_ids
                for source in sources
            ),
            date_sort,
        )

        # Step 3b: CVSS score filter (no-op when no bound is set)
        scored_vulns = self._filter_by_cvss(scored_vulns, cvss_min, cvss_max)

        # Step 4: sort by score (latest first)
        scored_vulns.sort(key=lambda x: x[0], reverse=order == "desc")

        # Step 5: total count before pagination
        total_count = len(scored_vulns)

        # Step 6: apply pagination
        paginated = scored_vulns[start:end]

        # Step 7: fetch the records of the page
        results = self._fetch_page(paginated)

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def get_vendor_product_vulnerabilities(
        self,
        vendor: str,
        product: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
        date_sort: str = "updated",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
    ) -> dict[str, Any]:
        """
        Get vulnerabilities for a given vendor and product,
        optionally filtered by assigner, limited to specific sources and paginated.
        Sorted by latest updated timestamp (from zset score).
        ``cvss_min`` / ``cvss_max`` restrict the results to entries whose
        indexed CVSS base score falls within the bounds.

        Returns:
            {
                "results": dict[str, list[tuple[str, dict[str, Any]]]],
                "total_count": int,
                "page_size": int,
                "page": int
            }
        """
        _v = vendor.strip().lower()
        _p = product.strip().lower()
        product_key = f"{_v}:{_p}:vulnerabilities"

        if date_sort not in ["reserved", "published", "updated"]:
            date_sort = "updated"

        if order not in ["desc", "asc"]:
            order = "desc"

        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec", "nvd", "fkie_nvd"]

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        results: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)

        # Step 1: fetch all vuln_ids for the vendor/product
        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            # Intersect product and assigner sets directly in Kvrocks
            vuln_ids = list(self.storage.sinter(product_key, assigner_key)) if assigner_key else []
        else:
            vuln_ids = list(self.storage.smembers(product_key))

        if not vuln_ids:
            return {"results": {}, "total_count": 0, "page_size": number, "page": page}

        scored_vulns = self._score_candidates(
            (
                (source, str(vuln_id))
                for vuln_id in vuln_ids
                for source in sources
            ),
            date_sort,
        )

        # Step 3b: CVSS score filter (no-op when no bound is set)
        scored_vulns = self._filter_by_cvss(scored_vulns, cvss_min, cvss_max)

        # Step 4: sort by score (latest first)
        scored_vulns.sort(key=lambda x: x[0], reverse=order == "desc")

        # Step 5: total count before pagination
        total_count = len(scored_vulns)

        # Step 6: apply pagination
        paginated = scored_vulns[start:end]

        # Step 7: fetch the records of the page
        results = self._fetch_page(paginated)

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def get_top_vendors(
        self, top_n: int = 10, period: str | None = "", source: str | None = None
    ) -> list[tuple[str, float]]:
        """
        Retrieve the top N vendors by ranking.

        :param top_n: Number of top vendors to retrieve
        :param period: Optional period string in 'YYYY' or 'YYYY-MM' format
        :param source: Optional source identifier (e.g., 'nvd', 'github', 'pysec')
        :return: List of (vendor, score) tuples
        """
        # Validate period
        if period:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")

        # Build key
        if source:
            key = f"vendors:ranking:{source}"
        else:
            key = "vendors:ranking"

        if period:
            key = f"{key}:{period}"

        # Query kvrocks
        return self.storage.zrevrange(key, 0, top_n - 1, withscores=True)

    def get_count(
        self,
        state: str = "published",
        source: str = "cvelistv5",
        period: str | None = "",
    ) -> int:
        """
        Retrieve the count for published or reserved vulnerabilities.

        :param state: Either "published" (default) or "reserved"
        :param source: Source identifier (default: "cvelistv5")
        :param period: Optional period string in 'YYYY' or 'YYYY-MM' format
        :return: Integer count (0 if not found)
        """
        if state not in ("published", "reserved"):
            raise ValueError("Invalid state. Use 'published' or 'reserved'.")

        key = f"{state}:count:{source}"

        if period:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")
            key = f"{key}:{period}"

        val = self.storage.get(key)
        return int(val) if val else 0

    def get_counts(
        self,
        periods: list[str],
        state: str = "published",
        source: str = "cvelistv5",
        basis: str = "date_published",
    ) -> dict[str, int]:
        """
        Batch variant of :meth:`get_count` fetching several periods in a single
        round-trip (MGET) instead of one GET per period.

        :param periods: Period strings in 'YYYY' or 'YYYY-MM' format.
        :param state: Either "published" (default) or "reserved".
        :param source: Source identifier (default: "cvelistv5").
        :param basis: Which population to count. "date_published" (default) counts
            every record carrying a date of ``state``, which is a historical statement
            and never changes for a past period. "state_published" counts only those
            whose lifecycle state is still PUBLISHED, so a withdrawal removes a record
            from its own publication year; it reads a separate family of counters,
            written by the indexing pass and absent for a source whose pass keeps no
            lifecycle index. Valid only with ``state="published"``, there being no
            current-state reading of a reservation date.
        :return: Mapping of each requested period to its count (0 if not found).
        """
        if state not in ("published", "reserved"):
            raise ValueError("Invalid state. Use 'published' or 'reserved'.")
        if basis not in ("date_published", "state_published"):
            raise ValueError("Invalid basis. Use 'date_published' or 'state_published'.")
        if basis == "state_published" and state != "published":
            raise ValueError("basis 'state_published' counts published records only.")
        if not periods:
            return {}
        for period in periods:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")

        family = "state_published" if basis == "state_published" else state
        keys = [f"{family}:count:{source}:{period}" for period in periods]
        values = self.storage.mget(keys)
        return {period: int(val) if val else 0 for period, val in zip(periods, values)}

    def get_published_timestamps(
        self,
        vulnerability_ids: list[str],
        source: str = "cvelistv5",
        chunk_size: int = 1000,
    ) -> dict[str, float]:
        """
        Publication timestamp of each given vulnerability id, read from the
        ``index:{source}:published`` sorted set (its score is the publication
        date as a POSIX timestamp).

        Ids absent from the index (never published by ``source``, or unknown)
        are left out of the result, so callers can tell "not published" apart
        from a real timestamp.

        :param vulnerability_ids: Ids to look up, in any case.
        :param source: Source whose published index is read (default: "cvelistv5").
        :param chunk_size: Number of ids per ZMSCORE round-trip.
        :return: Mapping of lowercase id to its publication timestamp.
        """
        index_key = f"index:{source}:published"
        ids = sorted({vuln_id.lower() for vuln_id in vulnerability_ids})
        published: dict[str, float] = {}
        for start in range(0, len(ids), chunk_size):
            chunk = ids[start : start + chunk_size]
            scores = self.storage.zmscore(index_key, chunk)  # type: ignore[no-untyped-call]
            for vuln_id, score in zip(chunk, scores):
                if score is not None:
                    published[vuln_id] = float(score)
        return published

    #
    # Assigner (CNA)
    #
    def get_assigner_vulnerabilities(
        self,
        assigner: str,
        sources: list[str] | None = None,
        date_sort: str = "published",
        order: str = "desc",
        number: int | None = 30,
        page: int | None = 1,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
    ) -> dict[str, Any]:
        """
        Retrieve vulnerabilities for a given assigner, sorted by publication date.

        Args:
            assigner: The CVE assigner short name or organization (case-insensitive).
            sources: Optional list of sources (e.g., ["cvelistv5", "ghsa"]).
            date_sort: Which ZSET to sort by ("published", "reserved", "updated").
            order: "asc" or "desc" sorting order.
            number: Number of items per page.
            page: Page number (1-based).

        Returns:
            {
                "results": dict[str, list[tuple[str, dict[str, Any]]]],
                "total_count": int,
                "page_size": int,
                "page": int,
            }
        """
        _a = assigner.strip().lower()
        if not _a:
            return {
                "results": {},
                "total_count": 0,
                "page_size": number,
                "page": page or 1,
            }

        if not sources:
            sources = ["cvelistv5"]

        if date_sort not in ["reserved", "published", "updated"]:
            date_sort = "published"

        if order not in ["asc", "desc"]:
            order = "desc"

        if not number:
            number = 30
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number
        end = start + number

        vuln_ids = list(self._get_assigner_vulnerability_ids(_a))
        if not vuln_ids:
            return {"results": {}, "total_count": 0, "page_size": number, "page": page}

        scored_vulns = self._score_candidates(
            (
                (source, str(vuln_id))
                for vuln_id in vuln_ids
                for source in sources
            ),
            date_sort,
        )

        # Step 2b: CVSS score filter (no-op when no bound is set)
        scored_vulns = self._filter_by_cvss(scored_vulns, cvss_min, cvss_max)

        # Step 3: sort
        scored_vulns.sort(key=lambda x: x[0], reverse=(order == "desc"))

        # Step 4: total count and pagination
        total_count = len(scored_vulns)
        paginated = scored_vulns[start:end]

        # Step 5: fetch the records of the page
        results = self._fetch_page(paginated)

        return {
            "results": results,
            "total_count": total_count,
            "page_size": number,
            "page": page,
        }

    def get_top_assigners(
        self, top_n: int = 10, period: str | None = "", source: str | None = None
    ) -> list[tuple[str, float]]:
        """
        Retrieve the top N assigners (CNAs) by ranking.

        :param top_n: Number of top assigners to retrieve
        :param period: Optional period string in 'YYYY' or 'YYYY-MM' format
        :param source: Optional source identifier (e.g., 'cvelistv5')
        :return: List of (assigner, score) tuples
        """
        # Validate period
        if period:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")

        # Build key
        key = f"assigners:ranking:{source or 'cvelistv5'}"
        if period:
            key = f"{key}:{period}"

        # Query Valkey
        return self.storage.zrevrange(key, 0, top_n - 1, withscores=True)

    def get_assigners_by_year(
        self, first_year: int = 1999, source: str | None = None
    ) -> dict[str, dict[str, int]]:
        """Publication count of every assigner (CNA), per publication year.

        Reads the prepared ``assigners:ranking:{source}:{YYYY}`` leaderboards
        (one pipelined ZRANGE per year, from ``first_year`` to the current
        one); years without a leaderboard are left out.

        :return: ``{year: {assigner: count}}``
        """
        prefix = f"assigners:ranking:{source or 'cvelistv5'}"
        years = [str(y) for y in range(first_year, datetime.now().year + 1)]
        pipe = self.storage.pipeline(transaction=False)
        for year in years:
            pipe.zrange(f"{prefix}:{year}", 0, -1, withscores=True)
        return {
            year: {assigner: int(score) for assigner, score in ranking}
            for year, ranking in zip(years, pipe.execute())
            if ranking
        }

    def _credits_ranking_key(
        self, period: str | None = "", source: str | None = None
    ) -> str:
        """Validated ranking zset key for a period/source selection."""
        if period and not (
            re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)
        ):
            raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")
        if source and not re.fullmatch(r"[a-z0-9_-]+", source):
            raise ValueError("Invalid source format.")
        key = f"credits:ranking:{source}" if source else "credits:ranking"
        if period:
            key = f"{key}:{period}"
        return key

    def get_top_credits(
        self,
        top_n: int = 10,
        period: str | None = "",
        source: str | None = None,
        offset: int = 0,
        descending: bool = True,
    ) -> list[tuple[str, float]]:
        """Return credited people and organizations ranked by advisory count.

        ``offset``/``top_n`` window the ranking for pagination; ``descending``
        False walks it from the least-credited entries up (a real ZRANGE, not
        a reversed page).
        """
        key = self._credits_ranking_key(period, source)
        if descending:
            ranking = self.storage.zrevrange(key, offset, offset + top_n - 1, withscores=True)
        else:
            ranking = self.storage.zrange(key, offset, offset + top_n - 1, withscores=True)
        if not ranking:
            # HMGET with zero fields is a protocol error, not an empty reply.
            return []
        names = self.storage.hmget("credits:names", [item[0] for item in ranking])
        return [(display or item[0], item[1]) for item, display in zip(ranking, names)]

    def count_credits(
        self, period: str | None = "", source: str | None = None
    ) -> int:
        """Number of entries in the selected credits ranking."""
        return self.storage.zcard(self._credits_ranking_key(period, source))

    def search_credits(
        self,
        query: str,
        period: str | None = "",
        source: str | None = None,
        limit: int = 1000,
    ) -> list[tuple[str, float]]:
        """Case-insensitive substring search over the credits ranking,
        best-credited matches first.

        Ranking members are stored lowercase/whitespace-normalized, so
        normalizing the query the same way makes the match case-insensitive.
        Kvrocks' ZSCAN MATCH only applies the literal prefix of a pattern and
        ignores the rest (still in 2.17), hence the client-side filter over a
        ZSCAN walk; ``limit`` caps the matches so one request cannot be made
        to build an unbounded result.
        """
        needle = normalize_credit_name(query)
        if not needle:
            return []
        key = self._credits_ranking_key(period, source)
        matches: list[tuple[str, float]] = []
        cursor = 0
        while True:
            cursor, chunk = self.storage.zscan(key, cursor=cursor, count=1000)
            for member, score in chunk:
                if needle in member:
                    matches.append((member, score))
            if cursor == 0 or len(matches) >= limit:
                break
        matches.sort(key=lambda item: (-item[1], item[0]))
        matches = matches[:limit]
        if not matches:
            return []
        names = self.storage.hmget("credits:names", [member for member, _ in matches])
        return [
            (display or member, score)
            for (member, score), display in zip(matches, names)
        ]

    def get_credit_vulnerability_ids(self, credit: str) -> list[str]:
        """Return advisories credited to ``credit``, most recently updated first."""
        normalized = normalize_credit_name(credit)
        sources = self.storage.smembers("credits:sources")
        if not sources:
            return []
        vulnerability_ids = [
            str(vulnerability_id)
            for vulnerability_id in self.storage.sunion(
                [f"credits:vulnerabilities:{source}:{normalized}" for source in sorted(sources)]
            )
        ]
        if not vulnerability_ids:
            return []
        scores: list[float | None] = []
        for start in range(0, len(vulnerability_ids), self._SCORE_BATCH_SIZE):
            batch = vulnerability_ids[start : start + self._SCORE_BATCH_SIZE]
            scores.extend(self.storage.zmscore("index", batch))  # type: ignore[no-untyped-call]
        scored = sorted(
            zip((score or 0 for score in scores), vulnerability_ids), reverse=True
        )
        return [vulnerability_id for _, vulnerability_id in scored]

    #
    # CAPEC
    #
    def get_capec(self, capec_id: str) -> dict[str, Any] | None:
        _capec_id = capec_id.lower()
        _capec = self.storage.get(_capec_id)
        if not _capec:
            return None
        capec = json.loads(_capec)
        return capec

    def list_capec(
        self, number: int | None = 30, page: int | None = None
    ) -> list[dict[str, Any]]:
        """This method will return a paginated list of CAPEC."""
        if not number:
            number = 10
        if page is None or page < 1:
            page = 1

        to_return = []
        start = (page - 1) * number
        for cwe_id in self.storage.zrevrangebyscore(
            "index:capec", "+Inf", "-Inf", start=start, num=number
        ):
            if cwe := self.get_capec(cwe_id):
                to_return.append(cwe)

        return to_return

    def nb_capec(self) -> int:
        """Returns the number of CAPEC."""
        return self.storage.zcount("index:capec", "-Inf", "+Inf")

    #
    # EMB3D
    #
    def get_emb3d(self, emb3d_id: str) -> dict[str, Any] | None:
        _emb3d_id = emb3d_id.lower()
        _emb3d = self.storage.get(_emb3d_id)
        if not _emb3d:
            return None
        emb3d = json.loads(_emb3d)
        return emb3d

    def list_emb3d(
        self, number: int | None = 30, page: int | None = None
    ) -> list[dict[str, Any]]:
        """This method will return a paginated list of items (Technique Identifier) from emb3d."""
        if not number:
            number = 10
        if page is None or page < 1:
            page = 1

        to_return = []
        start = (page - 1) * number
        for emb3d_id in self.storage.zrevrangebyscore(
            "index:emb3d", "+Inf", "-Inf", start=start, num=number
        ):
            if emb3d := self.get_emb3d(emb3d_id):
                to_return.append(emb3d)

        return to_return

    def get_linked_emb3d(
        self, vulnerability_id: str, number: int = 10, page: int = 1
    ) -> list[dict[str, Any]]:
        """
        Retrieve a paginated list of EMB3D linked to the given vulnerability ID
        that originate from the 'emb3d' source.

        Args:
            vulnerability_id (str): The ID of the vulnerability whose linked EMB3D entries to retrieve.
            number (int, optional): Number of results per page. Defaults to 10.
            page (int, optional): Page number to return (1-based). Defaults to 1.

        Returns:
            list[dict[str, Any]]: A list of vulnerability dictionaries from the 'emb3d' source.
        """
        _vid = vulnerability_storage_key(vulnerability_id)
        to_return: list[dict[str, Any]] = []

        for linked_vuln in self.storage.smembers(f"{_vid}:link"):
            if vuln := self.get_vulnerability(linked_vuln):
                if self.get_vulnerability_source(linked_vuln) == "emb3d":
                    to_return.append(vuln)
                # else:
                #     self.logger.warning(f"Unexpected source for {linked_vuln}")

        # Apply pagination
        start = (page - 1) * number
        end = start + number
        return to_return[start:end]

    def count_linked_emb3d(self, vulnerability_id: str) -> int:
        """Number of EMB3D threats linked to the given vulnerability.

        One ZMSCORE over the record's links instead of loading every linked
        record like :meth:`get_linked_emb3d`: the vulnerability page asks on
        every render, only to decide whether to show the EMB3D tab.
        """
        links = list(self.storage.smembers(f"{vulnerability_storage_key(vulnerability_id)}:link"))
        if not links:
            return 0
        scores = self.storage.zmscore("index:emb3d", links)  # type: ignore[no-untyped-call]
        return sum(score is not None for score in scores)

    def nb_emb3d(self) -> int:
        """Returns the number of get_emb3d."""
        return self.storage.zcount("index:emb3d", "-Inf", "+Inf")

    #
    # CWE
    #
    def get_cwe(self, cwe_id: str) -> dict[str, Any] | None:
        try:
            _cwe_id = normalize_cwe_id(cwe_id)
        except ValueError:
            return None
        _cwe = self.storage.get(_cwe_id)
        if not _cwe:
            return None
        cwe = json.loads(_cwe)
        cwe["entry_type"] = cwe_entry_type(cwe)
        return cwe

    @staticmethod
    def cwe_mapping_usage(cwe: dict[str, Any]) -> str:
        """Return the Mapping_Notes Usage of a CWE (e.g. Allowed, Discouraged, Prohibited)."""
        return mapping_usage(cwe)

    def _cwe_summaries(self) -> list[dict[str, Any]]:
        """Every catalogue entry's summary, most recently modified first.

        Two round trips: the index and the importer's summary hash. Entries
        imported before the hash existed are summarized from their records,
        fetched in batches, until the next import writes the hash.
        """
        cwe_ids = [
            cwe_id.decode() if isinstance(cwe_id, bytes) else cwe_id
            for cwe_id in self.storage.zrevrangebyscore("index:cwec", "+Inf", "-Inf")
        ]
        stored = {
            (key.decode() if isinstance(key, bytes) else key): value
            for key, value in self.storage.hgetall(CWE_SUMMARIES_KEY).items()
        }
        summaries = {cwe_id: json.loads(stored[cwe_id]) for cwe_id in cwe_ids if cwe_id in stored}
        missing = [cwe_id for cwe_id in cwe_ids if cwe_id not in summaries]
        for offset in range(0, len(missing), 500):
            batch = missing[offset : offset + 500]
            for cwe_id, raw in zip(batch, self.storage.mget(batch)):
                if raw:
                    summaries[cwe_id] = cwe_summary(json.loads(raw))
        return [{**summaries[cwe_id], "key": cwe_id} for cwe_id in cwe_ids if cwe_id in summaries]

    def _matching_cwe_summaries(
        self, exclude_usages: set[str] | None, entry_type: str | None
    ) -> list[dict[str, Any]]:
        excluded = {usage.lower() for usage in exclude_usages} if exclude_usages else set()
        return [
            entry
            for entry in self._cwe_summaries()
            if entry["usage"].lower() not in excluded
            and (not entry_type or entry["entry_type"] == entry_type)
        ]

    def _cwe_rankings(self, cwe_ids: list[str]) -> list[float | None]:
        """The number of linked vulnerabilities of each entry, in one round trip."""
        if not cwe_ids:
            return []
        return [
            score or None
            for score in self.storage.zmscore(  # type: ignore[no-untyped-call]
                "cwe:ranking", [cwe_id.upper() for cwe_id in cwe_ids]
            )
        ]

    def list_cwe_summaries(
        self,
        exclude_usages: set[str] | None = None,
        entry_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Light catalogue listing (``@ID``, ``@Name``, ``@Status``, ``entry_type``,
        ``usage``, ``ranking``), most recently modified first, without loading records.

        For select boxes, suggestions and the catalogue view, which need every
        entry but none of their content.
        """
        entries = self._matching_cwe_summaries(exclude_usages, entry_type)
        for entry, ranking in zip(entries, self._cwe_rankings([entry["key"] for entry in entries])):
            entry["ranking"] = ranking
        return entries

    def list_cwe(
        self,
        number: int | None = 30,
        page: int | None = None,
        exclude_usages: set[str] | None = None,
        entry_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return a paginated list of CWE with their last usage date.

        ``exclude_usages`` filters out CWEs whose Mapping_Notes Usage matches
        (case-insensitive), e.g. {"discouraged", "prohibited"}.
        ``entry_type`` selects Weakness, Grouping (also legacy Category), or View.
        Filters run on the summaries; only the returned page's records are read.
        """
        if not number:
            number = 10
        if page is None or page < 1:
            page = 1
        start = (page - 1) * number

        if exclude_usages or entry_type:
            cwe_ids = [
                entry["key"]
                for entry in self._matching_cwe_summaries(exclude_usages, entry_type)
            ][start : start + number]
        else:
            cwe_ids = self.storage.zrevrangebyscore(
                "index:cwec", "+Inf", "-Inf", start=start, num=number
            )
        if not cwe_ids:
            return []

        to_return = []
        for raw, ranking in zip(self.storage.mget(cwe_ids), self._cwe_rankings(cwe_ids)):
            if not raw:
                continue
            cwe = json.loads(raw)
            cwe["entry_type"] = cwe_entry_type(cwe)
            # The ranking index counts linked vulnerabilities.
            cwe["ranking"] = ranking
            to_return.append(cwe)
        return to_return

    def get_cwes_by_vulnerability(self, vuln_id: str) -> list[str]:
        """
        Return all CWE IDs linked to a given vulnerability.
        """
        key = f"{vulnerability_storage_key(vuln_id)}:cwe"
        return sorted(self.storage.smembers(key))

    def nb_cwe(self, exclude_usages: set[str] | None = None, entry_type: str | None = None) -> int:
        """Returns the number of CWE, optionally excluding Mapping_Notes Usage values."""
        if not exclude_usages and not entry_type:
            return self.storage.zcount("index:cwec", "-Inf", "+Inf")
        return len(self._matching_cwe_summaries(exclude_usages, entry_type))

    @staticmethod
    def _vuln_id_recency_key(vuln_id: str) -> tuple[int, int, int, str]:
        """Sort key ordering ids with a year-number suffix (cve-2024-1234,
        gcve-0-2024-1234, …) newest first; the rest (ghsa-*, …) after,
        alphabetically. The year is constrained to 19xx/20xx so all-digit
        GHSA segments don't masquerade as dates."""
        match = re.search(r"-((?:19|20)\d{2})-(\d+)$", vuln_id)
        if match:
            return (0, -int(match.group(1)), -int(match.group(2)), vuln_id)
        return (1, 0, 0, vuln_id)

    def get_vulnerabilities_by_cwe(
        self, cwe_id: str, page: int = 1, per_page: int = 50
    ) -> tuple[list[str], int]:
        """
        Retrieve a paginated list of CVE IDs associated with the given CWE,
        most recent identifiers first.

        Args:
            cwe_id (str): CWE identifier (e.g., "CWE-121").
            page (int): Page number (1-indexed).
            per_page (int): Number of items per page.

        Returns:
            "paginated": list[str]      # paginated CVE IDs
            "total": int,               # total number of CVEs
        """
        key = f"cwe:{normalize_cwe_id(cwe_id).upper()}:vulnerabilities"
        all_cves = sorted(self.storage.smembers(key), key=self._vuln_id_recency_key)
        total = len(all_cves)

        start = (page - 1) * per_page
        end = start + per_page
        paginated = all_cves[start:end]

        return paginated, total

    def get_top_cwe(
        self, top_n: int = 10, period: str | None = "", source: str = "cvelistv5"
    ) -> list[tuple[str, float]]:
        """
        Retrieve the top N CWE identifiers.

        :param r: Redis connection
        :param top_n: Number of top CWEs to retrieve
        :param period: Optional period string in 'YYYY' or 'YYYY-MM' format
        :return: List of (CWE ID, score) tuples
        """
        if period:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")
            key = f"cwe:ranking:{source}:{period}"
        else:
            key = f"cwe:ranking:{source}"

        return self.storage.zrevrange(key, 0, top_n - 1, withscores=True)

    def list_ranked_cwes(
        self,
        period: str | None = None,
        source: str = "cvelistv5",
        number: int | None = 30,
        page: int | None = None,
        sort_order: str = "desc",
    ) -> list[dict[str, Any]]:
        """
        Retrieve a paginated list of CWE entries ranked by occurrence.

        The ranking is based on Redis sorted sets and can be optionally filtered
        by a specific period (`YYYY` or `YYYY-MM`) and sorted in ascending or
        descending order.

        Args:
            number (int | None): Number of items per page. Defaults to 30.
                                If set to 0 or None, defaults to 10.
            page (int | None): Page number to retrieve. Defaults to 1 if not set or invalid.
            period (str | None): Optional period filter in 'YYYY' or 'YYYY-MM' format.
            sort_order (str): Sorting direction, either 'asc' or 'desc'. Defaults to 'desc'.

        Returns:
            list[dict[str, Any]]: A list of CWE entries with their associated ranking scores
                                in the `latest_release` field.

        Raises:
            ValueError: If the provided `period` does not match the expected format.
        """
        if not number:
            number = 10
        if page is None or page < 1:
            page = 1

        start = (page - 1) * number

        # Choose the correct Redis key
        if period:
            if not (re.match(r"^\d{4}$", period) or re.match(r"^\d{4}-\d{2}$", period)):
                raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")
            key = f"cwe:ranking:{source}:{period}"
        else:
            key = f"cwe:ranking:{source}"

        # Sort by score
        if sort_order == "asc":
            cwe_ids = self.storage.zrange(key, start, start + number - 1)
        else:
            cwe_ids = self.storage.zrevrange(key, start, start + number - 1)

        to_return = []
        for cwe_id in cwe_ids:
            if cwe := self.get_cwe(cwe_id):
                cwe["latest_release"] = self.storage.zscore(key, cwe_id)
                to_return.append(cwe)

        return to_return

    def get_sorted_ids_global(
        self,
        pairs: list[tuple[str, str]],
        date_sort: str = "updated",
        order: str = "desc",
        keep_missing: bool = False,
        cvss_min: float | None = None,
        cvss_max: float | None = None,
    ) -> list[tuple[str, str]]:
        """
        Global ordering across sources using KV zset scores.

        Args:
            pairs: list of (source, vuln_id) pairs
            date_sort: "updated" / "published" / "reserved"
            order: "asc" or "desc"
            keep_missing: if True, pairs with missing score are kept at the end
                         (stable in original order). If False, they are dropped.
            cvss_min / cvss_max: when set, drop pairs whose indexed CVSS base
                         score is missing or outside the bounds (applied
                         before ordering, so pagination counts stay correct).

        Returns:
            list of (source, vuln_id) sorted globally by zset score.
        """
        if not pairs:
            return []

        if cvss_min is not None or cvss_max is not None:
            filtered = self._filter_by_cvss(
                [(0.0, src, vid) for src, vid in pairs], cvss_min, cvss_max
            )
            pairs = [(src, vid) for _, src, vid in filtered]
            if not pairs:
                return []

        scores = [
            score
            for _, _, score in self._iter_zscores(
                (self._index_key(src, date_sort), vid) for src, vid in pairs
            )
        ]
        reverse = order == "desc"

        scored: list[tuple[float, int, str, str]] = (
            []
        )  # (score, original_pos, src, vid)
        missing: list[tuple[int, str, str]] = []  # (original_pos, src, vid)

        for i, ((src, vid), sc) in enumerate(zip(pairs, scores)):
            if sc is None:
                if keep_missing:
                    missing.append((i, src, vid))
                continue
            scored.append((float(sc), i, src, vid))

        scored.sort(key=lambda t: (t[0], t[1]), reverse=reverse)

        out = [(src, vid) for _, _, src, vid in scored]

        if keep_missing and missing:
            missing.sort(key=lambda t: t[0])
            out.extend([(src, vid) for _, src, vid in missing])

        return out

    def get_vendor_vulnerability_ids(
        self,
        vendor: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
    ) -> list[str]:
        """
        Return vulnerability IDs for a vendor (optionally vendor ∩ assigner),
        restricted to selected sources.
        """
        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec", "nvd", "fkie_nvd"]

        _v = vendor.strip().lower()
        vendor_key = f"{_v}:vulnerabilities"

        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            vuln_ids = self.storage.sinter(vendor_key, assigner_key) if assigner_key else set()
        else:
            vuln_ids = self.storage.smembers(vendor_key)

        ids: list[str] = []
        for vid in vuln_ids or []:
            ids.append(
                vid.decode("utf-8", errors="replace")
                if isinstance(vid, (bytes, bytearray))
                else str(vid)
            )

        if not ids:
            return []

        # Filter to selected sources: keep id if present in ANY index:<source>
        allowed = self._indexed_in_any(ids, sources)
        return [vid for vid in ids if vid in allowed]

    def get_vendor_product_vulnerability_ids(
        self,
        vendor: str,
        product: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
    ) -> list[str]:
        """
        Return ALL vulnerability IDs for a given vendor+product,
        optionally filtered by assigner, restricted to selected sources.
        """
        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec", "nvd", "fkie_nvd"]

        _v = vendor.strip().lower()
        _p = product.strip().lower()
        product_key = f"{_v}:{_p}:vulnerabilities"

        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            raw_ids = self.storage.sinter(product_key, assigner_key) if assigner_key else set()
        else:
            raw_ids = self.storage.smembers(product_key)

        if not raw_ids:
            return []

        ids: list[str] = []
        for vid in raw_ids:
            if isinstance(vid, (bytes, bytearray)):
                ids.append(vid.decode("utf-8", errors="replace"))
            else:
                ids.append(str(vid))

        if not ids:
            return []

        allowed = self._indexed_in_any(ids, sources)
        return [vid for vid in ids if vid in allowed]

    def get_product_vulnerability_ids(
        self,
        product: str,
        assigner: str | None = None,
        sources: list[str] | None = None,
    ) -> list[str]:
        """
        Return ALL vulnerability IDs for a given product (across all vendors),
        optionally filtered by assigner, restricted to selected sources.
        """
        if not sources:
            sources = ["cvelistv5", "ghsa", "pysec", "nvd", "fkie_nvd"]

        _p = product.strip().lower()
        product_key = f"product:{_p}:vulnerabilities"

        if assigner:
            assigner_key = self._assigner_vulnerabilities_key(assigner)
            raw_ids = self.storage.sinter(product_key, assigner_key) if assigner_key else set()
        else:
            raw_ids = self.storage.smembers(product_key)

        if not raw_ids:
            return []

        ids: list[str] = []
        for vid in raw_ids:
            if isinstance(vid, (bytes, bytearray)):
                ids.append(vid.decode("utf-8", errors="replace"))
            else:
                ids.append(str(vid))

        if not ids:
            return []

        allowed = self._indexed_in_any(ids, sources)
        return [vid for vid in ids if vid in allowed]

    def get_assigner_vulnerability_ids(
        self,
        assigner: str,
        sources: list[str] | None = None,
    ) -> list[str]:
        """
        Return all vulnerability IDs for a given assigner, restricted to selected sources.
        """
        _a = assigner.strip().lower()
        if not _a:
            return []

        if not sources:
            sources = ["cvelistv5"]

        raw_ids = self._get_assigner_vulnerability_ids(_a)

        if not raw_ids:
            return []

        ids: list[str] = []
        for vid in raw_ids:
            if isinstance(vid, (bytes, bytearray)):
                ids.append(vid.decode("utf-8", errors="replace"))
            else:
                ids.append(str(vid))

        if not ids:
            return []

        allowed = self._indexed_in_any(ids, sources)
        return [vid for vid in ids if vid in allowed]

    def get_vulnerability_state_timeframe(
        self,
        page_size: int | None = 30,
        page: int | None = 1,
        state: str | None = None,
        year: str | None = None,
        reserved_lt: float | None = None,
        reserved_gt: float | None = None,
        modified_lt: float | None = None,
        modified_gt: float | None = None,
        assigner: str | None = None,
        assigner_short_name: str | None = None,
        adp_short_name: str | None = None,
        cna_modified: bool | None = None,
    ) -> tuple[list[str], int]:
        # Key for only getting GNA sources?
        local_instance_name = get_config("generic", "local_instance_name")
        key = f"index:{local_instance_name}"
        # key = f"index"
        modified_key = f"{key}:cna_modified" if cna_modified else key
        reserved_key = f"{key}:reserved"

        if state is not None and state.lower() not in (
            "published",
            "reserved",
            "rejected",
        ):
            raise ValueError("Invalid state.")

        if year is not None and not (
            re.match(r"^\d{4}$", year) or re.match(r"^\d{4}-\d{2}$", year)
        ):
            raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")

        if page is None or page < 1:
            page = 1

        if page_size is None or page_size < 1:
            page_size = 30

        start = (page - 1) * page_size
        end = start + page_size - 1

        candidates: set[str] | None = None

        def intersect_with(ids: Iterable[str]) -> None:
            nonlocal candidates
            ids_set = set(ids)
            if candidates is None:
                candidates = ids_set
            else:
                candidates &= ids_set

        if modified_lt is not None or modified_gt is not None:
            min_score = float("-inf") if modified_gt is None else modified_gt
            max_score = float("inf") if modified_lt is None else modified_lt

            modified_members = self.storage.zrangebyscore(
                modified_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(modified_members)

        if reserved_lt is not None or reserved_gt is not None:
            min_score = float("-inf") if reserved_gt is None else reserved_gt
            max_score = float("inf") if reserved_lt is None else reserved_lt
            reserved_members = self.storage.zrangebyscore(
                reserved_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(reserved_members)

        if year is not None:
            year_key = f"{key}:{year}"  # TODO: Check Key -> Create New index for filtering by year
            # There is no index that contains the needed candidates ->  only count
            year_members = self.storage.smembers(year_key)
            intersect_with(year_members)

        if state is not None:
            state_key = f"{key}:state:{state.lower()}"
            state_member = self.storage.zrange(state_key, 0, -1)
            intersect_with(state_member)

        if assigner is not None:
            assigner_key = f"assignerOrgId:{assigner.strip().lower()}:vulnerabilities"
            assigner_members = self.storage.smembers(assigner_key)
            intersect_with(assigner_members)

        if assigner_short_name is not None:
            assigner_sn_members = self._get_assigner_vulnerability_ids(
                assigner_short_name
            )
            intersect_with(assigner_sn_members)

        if adp_short_name is not None:
            adp_key = f"adp:shortName:{adp_short_name.strip().lower()}"
            adp_members = self.storage.smembers(adp_key)
            intersect_with(adp_members)

        # No filters at all
        if candidates is None:
            total_count = self.storage.zcard(modified_key)
            vuln_ids = self.storage.zrevrange(modified_key, start, end)
            return vuln_ids, total_count

        total_count = len(candidates)
        if total_count == 0:
            return [], 0

        candidate_list = list(candidates)
        vuln_ids = candidate_list[start : end + 1]

        return vuln_ids, total_count

    def get_vulnerability_id_state_timeframe(
        self,
        page_size: int | None = 30,
        page: int | None = None,
        state: str | None = None,
        year: str | None = None,
        reserved_lt: float | None = None,
        reserved_gt: float | None = None,
        modified_lt: float | None = None,
        modified_gt: float | None = None,
        sort_by: str | None = "modified",
        sort_dir: str | None = "desc",
        search: str | None = None,
    ) -> tuple[list[str], int]:
        key = "ids"
        modified_key = f"{key}:modified"
        reserved_key = f"{key}:reserved"
        if year is not None:
            year_key = f"{key}:year:{year}"
        if state is not None:
            state_key = f"{key}:state:{state.lower()}"

        if state is not None and state.lower() not in (
            "published",
            "reserved",
            "rejected",
        ):
            raise ValueError("Invalid state.")

        if year is not None and not (
            re.match(r"^\d{4}$", year) or re.match(r"^\d{4}-\d{2}$", year)
        ):
            raise ValueError("Invalid period format. Use 'YYYY' or 'YYYY-MM'.")

        if page is None or page < 1:
            page = 1

        if page_size is None or page_size < 1:
            page_size = 30

        start = (page - 1) * page_size
        end = start + page_size - 1

        candidates: set[str] | None = None

        def intersect_with(ids: Iterable[str]) -> None:
            nonlocal candidates
            ids_set = set(ids)
            if candidates is None:
                candidates = ids_set
            else:
                candidates &= ids_set

        if modified_lt is not None or modified_gt is not None:
            min_score = float("-inf") if modified_gt is None else modified_gt
            max_score = float("inf") if modified_lt is None else modified_lt

            modified_members = self.storage.zrangebyscore(
                modified_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(modified_members)

        if reserved_lt is not None or reserved_gt is not None:
            min_score = float("-inf") if reserved_gt is None else reserved_gt
            max_score = float("inf") if reserved_lt is None else reserved_lt
            reserved_members = self.storage.zrangebyscore(
                reserved_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(reserved_members)

        if year is not None:
            year_members = self.storage.smembers(year_key)
            intersect_with(year_members)

        if state is not None:
            state_member = self.storage.smembers(state_key)
            intersect_with(state_member)

        # Substring search on the vuln_id. If no other filter is active, seed
        # the candidate set from ids:modified so we can apply the substring
        # filter without scanning the whole keyspace.
        search_lower = search.strip().lower() if search else None
        if search_lower:
            if candidates is None:
                candidates = set(self.storage.zrange(modified_key, 0, -1))
            candidates = {vid for vid in candidates if search_lower in vid.lower()}

        sort_field = sort_by if sort_by in ("created", "modified") else "modified"
        descending = (sort_dir or "desc").lower() != "asc"

        # No filters at all
        if candidates is None:
            total_count = self.storage.zcard(modified_key)
            if sort_field == "modified":
                if descending:
                    vuln_ids = self.storage.zrevrange(modified_key, start, end)
                else:
                    vuln_ids = self.storage.zrange(modified_key, start, end)
                return vuln_ids, total_count
            # sort_by == "created" — need to read each entry's time.created
            all_ids = list(self.storage.zrange(modified_key, 0, -1))
            sorted_ids = self._sort_ids_by_created(all_ids, descending)
            return sorted_ids[start : end + 1], total_count

        total_count = len(candidates)
        if total_count == 0:
            return [], 0

        # Sort the candidate set so the paginated slice is stable.
        # Candidates without a value for the sort field land at the bottom.
        candidate_list = list(candidates)
        if sort_field == "modified":
            scores = self.storage.zmscore(modified_key, candidate_list)  # type: ignore[no-untyped-call]  # noqa
            candidate_list = [
                vid
                for _score, vid in sorted(
                    zip(scores, candidate_list),
                    key=lambda pair: (
                        pair[0]
                        if pair[0] is not None
                        else (float("-inf") if descending else float("inf"))
                    ),
                    reverse=descending,
                )
            ]
        else:
            candidate_list = self._sort_ids_by_created(candidate_list, descending)
        vuln_ids = candidate_list[start : end + 1]

        return vuln_ids, total_count

    def _sort_ids_by_created(self, vuln_ids: list[str], descending: bool) -> list[str]:
        """Sort vuln_ids by each ID entry's time.created field. Reads
        ids:{vuln_id} for each via MGET, which is O(N) — acceptable for the
        intended dialog sizes."""
        if not vuln_ids:
            return []
        raw_entries = self.storage.mget([f"ids:{vid}" for vid in vuln_ids])
        sentinel = "" if descending else "￿"
        pairs: list[tuple[str, str]] = []
        for vid, raw in zip(vuln_ids, raw_entries):
            ts: str | None = None
            if raw is not None:
                try:
                    entry = orjson.loads(raw)
                    ts = entry.get("time", {}).get("created")
                except (orjson.JSONDecodeError, TypeError, AttributeError):
                    ts = None
            pairs.append((ts if ts is not None else sentinel, vid))
        pairs.sort(key=lambda p: p[0], reverse=descending)
        return [vid for _, vid in pairs]

    def get_vulnerability_id_entry(self, id: str) -> dict[str, Any] | None:
        raw = self.storage.get(f"ids:{id.lower()}")
        if raw is None:
            return None
        return orjson.loads(raw)

    def _encode_cursor(self, offset: int, limit: int) -> str:
        payload = {
            "offset": offset,
            "limit": limit,
        }
        raw = orjson.dumps(payload)
        return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")

    def _decode_cursor(self, cursor: str) -> dict[str, Any]:
        try:
            padding = "=" * (-len(cursor) % 4)
            raw = base64.urlsafe_b64decode(cursor + padding)
            payload = orjson.loads(raw)

            if not isinstance(payload, dict):
                raise ValueError

            return payload
        except Exception as exc:
            raise ValueError("Invalid cursor.") from exc

    def get_vulnerability_state_timeframe_cursor(
        self,
        page_size: int | None = 30,
        next_page: str | None = None,
        previous_page: str | None = None,
        state: str | None = None,
        year: str | None = None,
        reserved_lt: float | None = None,
        reserved_gt: float | None = None,
        modified_lt: float | None = None,
        modified_gt: float | None = None,
        assigner: str | None = None,
        assigner_short_name: str | None = None,
        adp_short_name: str | None = None,
        cna_modified: bool | None = None,
    ) -> tuple[list[str], int, str | None, str | None]:
        """
        Cursor-paginated CVE/vulnerability lookup.

        Returns:
            vuln_ids, total_count, next_cursor, previous_cursor
        """

        local_instance_name = get_config("generic", "local_instance_name")

        key = f"index:{local_instance_name}"
        modified_key = f"{key}:cna_modified" if cna_modified else key
        reserved_key = f"{key}:reserved"

        cursor = next_page or previous_page

        if cursor is None:
            start = 0
        else:
            cursor_payload = self._decode_cursor(cursor)
            start = int(cursor_payload.get("offset", 0))

            if start < 0:
                start = 0

        if page_size is None:
            page_size = 30
        if not 1 <= page_size <= 500:
            raise ValueError("Page size must be between 1 and 500.")
        # Fetch one extra item so we can know if there is another page.
        fetch_size = page_size + 1

        candidates: set[str] | None = None

        def intersect_with(ids: Iterable[str]) -> None:
            nonlocal candidates

            ids_set = set(ids)

            if candidates is None:
                candidates = ids_set
            else:
                candidates &= ids_set

        if modified_lt is not None or modified_gt is not None:
            min_score = float("-inf") if modified_gt is None else modified_gt
            max_score = float("inf") if modified_lt is None else modified_lt

            modified_members = self.storage.zrangebyscore(
                modified_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(modified_members)

        if reserved_lt is not None or reserved_gt is not None:
            min_score = float("-inf") if reserved_gt is None else reserved_gt
            max_score = float("inf") if reserved_lt is None else reserved_lt

            reserved_members = self.storage.zrangebyscore(
                reserved_key,
                min_score,
                max_score,
                withscores=False,
            )
            intersect_with(reserved_members)

        if year is not None:
            year_key = f"{key}:{year}"
            year_members = self.storage.smembers(year_key)
            intersect_with(year_members)

        if state is not None:
            state_key = f"{key}:state:{state.lower()}"
            state_members = self.storage.zrange(state_key, 0, -1)
            intersect_with(state_members)

        if assigner is not None:
            assigner_key = f"assignerOrgId:{assigner.strip().lower()}:vulnerabilities"
            assigner_members = self.storage.smembers(assigner_key)
            intersect_with(assigner_members)

        if assigner_short_name is not None:
            assigner_short_name_members = self._get_assigner_vulnerability_ids(
                assigner_short_name
            )
            intersect_with(assigner_short_name_members)

        if adp_short_name is not None:
            adp_key = f"adp:shortName:{adp_short_name.strip().lower()}"
            adp_members = self.storage.smembers(adp_key)
            intersect_with(adp_members)

        # Fast path: no filters at all.
        # We can directly page over the sorted index.
        if candidates is None:
            total_count = self.storage.zcard(modified_key)

            raw_ids = self.storage.zrevrange(
                modified_key,
                start,
                start + fetch_size - 1,
            )

            has_next = len(raw_ids) > page_size
            vuln_ids = raw_ids[:page_size]

            next_cursor = None
            previous_cursor = None

            if has_next:
                next_cursor = self._encode_cursor(
                    offset=start + page_size,
                    limit=page_size,
                )

            if start > 0:
                previous_cursor = self._encode_cursor(
                    offset=max(start - page_size, 0),
                    limit=page_size,
                )

            return vuln_ids, total_count, next_cursor, previous_cursor

        if len(candidates) == 0:
            return [], 0, None, None

        # Filtered path.
        # Cursor pagination needs stable ordering.
        # Therefore we sort candidates by their score in the modified index.
        scored_ids = [
            (vuln_id, score)
            for _, vuln_id, score in self._iter_zscores(
                (modified_key, vuln_id) for vuln_id in candidates
            )
            if score is not None
        ]

        scored_ids.sort(
            key=lambda item: (
                float(item[1]),
                item[0],
            ),
            reverse=True,
        )

        ordered_ids = [vuln_id for vuln_id, _score in scored_ids]
        total_count = len(ordered_ids)

        if total_count == 0:
            return [], 0, None, None

        raw_page_ids = ordered_ids[start : start + fetch_size]

        has_next = len(raw_page_ids) > page_size
        vuln_ids = raw_page_ids[:page_size]

        next_cursor = None
        previous_cursor = None

        if has_next:
            next_cursor = self._encode_cursor(
                offset=start + page_size,
                limit=page_size,
            )

        if start > 0:
            previous_cursor = self._encode_cursor(
                offset=max(start - page_size, 0),
                limit=page_size,
            )

        return vuln_ids, total_count, next_cursor, previous_cursor
