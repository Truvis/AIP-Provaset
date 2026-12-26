"""The NVD as the last source, for attacked flaws about which neither the record nor a notice of the maker names a version.

Its people read the notices and write the versions down as CPE names. That helps
where the maker's words are behind a login today (Citrix, Ivanti) or where another
organisation wrote the record: HackerOne calls Connect Secure 9.1R17 good for
CVE-2023-46805, and the NVD lists 9.1R17.2 among the affected ones.

Only "affected" is taken from it. The end of a range here is never a reason to
call a version good, and a version that is not named is unknown.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Iterator

from ..cvelist import devices
from ..cvelist.schemes import compare, first_of_line, parse
from .shelf import Listed

FEED = "nvd"
API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"


def wanted(cves: Iterable[str], month: str) -> list[Listed]:
    """One request per flaw, again once a month."""
    found = sorted({cve.strip().upper() for cve in cves})
    return [Listed(API_URL.format(cve=cve), month) for cve in found if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve)]


def _plain(version: str, update: str, edition: str) -> str:
    return version if update in ("*", "-") else ""


def _ivanti(version: str, update: str, edition: str) -> str:
    """9.1 with the update r18.2 is 9.1R18.2."""
    match = re.fullmatch(r"r([0-9]{1,2}(?:\.[0-9]{1,3})?)", update.replace("\\", ""))
    return f"{version}R{match.group(1)}" if match else _plain(version, update, edition)


def _netscaler(version: str, update: str, edition: str) -> str:
    return _plain(version, update, edition) + (" FIPS" if edition in ("fips", "ndcpp") else "")


# Product in a CPE name -> system and the way to its version.
_PRODUCTS: tuple[tuple[re.Pattern[str], str, Callable[[str, str, str], str]], ...] = (
    (re.compile(r"citrix:(?:application_delivery_controller_firmware|(?:netscaler_)?gateway_firmware|netscaler_(?:application_delivery_controller|gateway))"), "netscaler", _netscaler),
    (re.compile(r"(?:ivanti:|pulsesecure:pulse_)connect_secure"), "ivanti-connect-secure", _ivanti),
    (re.compile(r"(?:ivanti:|pulsesecure:pulse_)policy_secure"), "ivanti-policy-secure", _ivanti),
    (re.compile(r"ivanti:endpoint_manager_mobile|mobileiron:core"), "ivanti-epmm", _plain),
    (re.compile(r"f5:big-ip_[a-z_-]+"), "bigip", _plain),
)


def _full(system: devices.System, version: str) -> str:
    """A version as the scheme writes it: "12.1" as the beginning of a branch, "11.10" of the management of phones."""
    if system.id == "netscaler" and re.fullmatch(r"[0-9]{1,2}\.[0-9]( FIPS)?", version):
        return re.sub(r"^([0-9.]+)", r"\1-0.0", version)
    if system.id == "ivanti-epmm" and re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}", version):
        return version + ".0"
    return version


def read(document: Any) -> Iterator[tuple[devices.System, str, devices.Said]]:
    """What an answer of the interface says about our systems."""
    try:
        for item in document["vulnerabilities"]:
            cve = item["cve"]
            found: dict[str, devices.Said] = {}
            for configuration in cve.get("configurations") or []:
                if configuration.get("negate"):
                    raise ValueError("a negated configuration")
                for match in (m for node in configuration["nodes"] for m in node["cpeMatch"] if m["vulnerable"]):
                    parts = re.split(r"(?<!\\):", match["criteria"])
                    known = next(((devices.BY_ID[i], way) for product, i, way in _PRODUCTS if product.fullmatch(":".join(parts[3:5]))), None)
                    if known is not None:
                        _match(known[0], found.setdefault(known[0].id, devices.Said(open=True)), match, parts, known[1])
            for identifier, said in found.items():
                yield devices.BY_ID[identifier], cve["id"].removeprefix("CVE-"), said
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError(f"no answer of the NVD: {type(exc).__name__} {exc}") from None


def _match(system: devices.System, said: devices.Said, match: dict[str, Any], parts: list[str], way: Callable[[str, str, str], str]) -> None:
    scheme, edition = system.scheme, parts[9]
    end, last, start = (match.get(key) for key in ("versionEndExcluding", "versionEndIncluding", "versionStartIncluding"))
    if parts[5] == "*":
        if not end or last:
            said.doubts.add(devices.NOT_READ)  # "up to and including 9.0" does not say whether 9.0R3 is meant
            return
        end = _full(system, way(end, "*", edition))
        first = _full(system, way(start, "*", edition)) if start else first_of_line(scheme, end)
        if parse(scheme, end) is None or compare(scheme, first, end) != -1:
            said.doubts.add(devices.NOT_READ)
            return
        said.ranges.add((first, end))
        return
    if system.id == "netscaler" and "-" not in parts[5]:
        said.doubts.add(devices.NOT_READ)  # "13.0": the whole branch, repaired builds included (CVE-2019-19781). A hint and no row
        return
    version = _full(system, way(parts[5], parts[6], edition))
    if parts[6] == "*" and scheme == "ivanti" and re.fullmatch(r"[0-9]{1,2}\.[0-9]", version):
        said.ranges.add((f"{version}R0", ""))  # 9.0 with any update: the whole branch
    elif parse(scheme, version) is not None:
        said.listed.add(version)
    else:
        said.doubts.add(devices.NOT_READ)
