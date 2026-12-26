"""Excerpts of Microsoft's pages and monthly documents, for the tests of provaforge.microsoft and of the lists.

The builds, days and KB numbers of Windows, Exchange and Office are the real
ones of the places where Microsoft's sources do not agree. Flaws with the year
2099 are invented.
"""

from __future__ import annotations

import json
from typing import Any

from provaforge.microsoft import health, months, products

HELP = "https://support.microsoft.com/help/"


def _table(head: str, *rows: str) -> str:
    names = head.split("|")
    out = [f"| {' | '.join(names)} |", f"|{' --- |' * len(names)}"]
    return "\n".join(out + [f"| {' | '.join(row.split('|'))} |" for row in rows]) + "\n\n"


def _history(heading: str, *rows: str) -> str:
    """"2026-12 B|2026-12-08|26100.34029|5134635" is a line of the history of builds."""
    cells = [r.split("|") for r in rows]
    return f"**{heading}**\n\n" + _table("Servicing option|Update type|Availability date|Build|KB article", *(f"LTSC|{t}|{d}|{b}|{f'[KB{k}]({HELP}{k})' if k else ''}" for t, d, b, k in cells))


def _calendar(heading: str, *rows: str) -> str:
    cells = [r.split("|") for r in rows]
    return f"### {heading}\n\n" + _table("Month|Update type|Type|Availability date|Build|KB article", *(f"x|{t}|{c}|{d}|{b}|[KB{k}]({HELP}{k})" for t, c, d, b, k in cells))


SERVER = (
    "# Windows Server release information\n\n"
    + _history(
        "Windows Server 2025 (OS build 26100)",
        "2026-12 OOB|2026-12-10|26100.34034|5143580", "2026-12 B|2026-12-08|26100.34029|5134635", "2026-11 B|2026-11-10|26100.33822|5131080",
        "2026-10 OOB|2026-10-26|26100.33674|5134137", "2026-10 B|2026-10-13|26100.33650|5126646", "2026-06 B|2026-06-09|26100.32995|5094125", "2024-10 A|2024-11-01|26100.1742|",
    )
    + _history(
        "Windows Server 2022 (OS build 20348)",
        "2022-11 OOB|2022-11-17|20348.1251|5021656", "2022-11 B|2022-11-08|20348.1249|5019081", "2022-10 B|2022-10-11|20348.1129|5018421", "2022-06 B|2022-06-14|20348.768|5014678",
    )
    + _history(
        "Windows Server 2016 (OS build 14393)",
        "2026-12 B|2026-12-08|14393.9782|5134786", "2022-08 B|2022-08-09|14393.5291|5016622", "2021-05 B|2021-05-11|14393.4402|5003197", "2018-12 OOB|2018-12-19|14393.2670|4483229", "2018-12 B|2018-12-11|14393.2665|4471321",
    )
    + _calendar(
        "Windows Server 2025 (OS build 26100)",
        "2026.10 B|Baseline (Restart)|2026-10-13|26100.33650|5126646", "2026.11 B|Hotpatch|2026-11-10|26100.33730|5131077", "2026.12 B|Hotpatch|2026-12-08|26100.33917|5134633",
    )
)
CLIENT = "# Windows 11 release information\n\n" + _history(
    "Version 24H2 (OS build 26100)",
    "2026-12 B|2026-12-08|26100.10248|5135566", "2026-11 B|2026-11-10|26100.9974|5132061", "2026-10 B|2026-10-13|26100.9711|5127648", "2026-06 B|2026-06-09|26100.8655|5094126", "2024-11 B|2024-11-12|26100.2314|5046617",
)
OLD_CLIENT = "# Windows 10 - release information\n\n" + _history("Version 1607 (OS build 14393)", "2018-12 OOB|2018-12-19|14393.2670|4483229", "2018-12 B|2018-12-11|14393.2665|4471321")


def _menu(title: str, *items: str) -> str:
    links = "".join(f'<li class="learnRenderLeftNavArticle"><a href="x" class="learnRenderLeftNavLink">{item}</a></li>' for item in items)
    return f'<div class="learnRenderLeftNavCategoryTitle">\n<a href="x">{title}</a>\n</div><ul>{links}</ul>'


NOTES = (
    "<html><nav>"
    + _menu(
        "Release notes for Hotpatch on Windows 11 Enterprise version 24H2", "Release notes", "December 14, 2026\u2014Hotpatch KB5144098 (OS Build 26300.10191, 26200.10191 and 26100.10191) Out-of-band",
        "November 10, 2026\u2014KB5135385 Security Update for Windows PowerShell (OS Builds 26300.9911, 26200.9911, and 26100.9911)", "November 10, 2026\u2014Hotpatch KB5132043 (OS Builds 26300.9911, 26200.9911, and 26100.9911)",
        "October 13, 2026\u2014Baseline", "KB5066360\u2014Security Update for Windows PowerShell (Hotpatch)",
    )
    + _menu(
        "Release notes for hotpatch on Windows Server 2025 Datacenter Azure Edition", "Release notes", "December 14, 2026\u2014Hotpatch KB5143994 (OS Build 26100.33923) Out-of-band",
        "December 8, 2026\u2014Hotpatch KB5134633 (OS Build 26100.33917)", "November 10, 2026\u2014KB5135386 Security Update for Windows PowerShell (OS Build 26100.33730)", "November 10, 2026\u2014Hotpatch KB5131077 (OS Build 26100.33730)",
        "October 13, 2026\u2014Baseline",
    )
    + _menu(
        "Release notes for hotpatch in Azure Automanage for Windows Server 2022", "November 8, 2022\u2014Hotpatch KB5019080 (OS Build 20348.1251)", "October 11, 2022\u2014Baseline",
        "June 14, 2022\u2014Hotpatch KB5014677 (OS Build 20348.770)",
    )
    + _menu("How to get Windows updates", "Something else")
    + "</nav></html>"
)

PAGES = {"windows-server-release-info": SERVER, "release-information": OLD_CLIENT, "windows11-release-information": CLIENT}

EXCHANGE = "## Exchange Server SE\n\n" + _table(
    "Product name|Release date|Build number(short format)|Build number(long format)",
    f"[Exchange Server SE CU1 Dec26SU]({HELP}5133456)|December 10, 2026|15.02.2956.6|15.02.2956.006", f"[Exchange Server SE CU1]({HELP}5086984)|December 10, 2026|15.02.2956.4|15.02.2956.004",
    f"[Exchange Server SE RTM Nov26SU]({HELP}5133453)|November 10, 2026|15.2.2562.57|15.02.2562.057", "Exchange Server SE RTM|July 1, 2025|15.2.2562.17|15.02.2562.017",
    f"[Exchange Server 2019 CU15 Oct26SU]({HELP}5128896)|October 13, 2026|15.2.1748.55|15.02.1748.055", "Exchange Server 2019 CU15 (2025H1)|February 10, 2025|15.2.1748.10|15.02.1748.010",
    f"[Exchange Server 2019 CU4 Mar21SU]({HELP}5000871)|March 2, 2021|15.2.529.13|15.02.0529.013", "Exchange Server 2019 CU4|December 17, 2019|15.2.529.5|15.02.0529.005",
    f"[Exchange Server 2019 CU1 Mar21SU]({HELP}5000871)|March 2, 2021|15.2.330.11|15.02.0330.011", "Exchange Server 2019 CU1|February 12, 2019|15.2.330.5|15.02.0330.005",
    "Exchange Server 2016 CU23 (2022H1)|April 20, 2022|15.1.2507.6|15.01.2507.006", "Exchange Server 2013 CU23|June 18, 2019|15.0.1497.2|15.00.1497.002",
)


def _sql(*rows: str) -> str:
    head = "<tr><th>Build number or version</th><th>Service pack</th><th>Update</th><th>Knowledge Base number</th><th>Release date</th></tr>"
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row.split("|")) + "</tr>" for row in rows)
    return f"<table>{head}{body}</table>"


SQL = "<h3>SQL Server 2022</h3>" + _sql(
    "16.0.4335.5|None|CU28 + GDR|KB5133578|December 08, 2026", "16.0.4325.4|None|CU28|KB5125472|November 12, 2026", "16.0.4003.1|None|CU1|KB5022375|February 16, 2023",
    "16.0.1230.4|None|GDR|KB5136059|December 08, 2026", "16.0.1000.6|None|RTM|NA|November 16, 2022",
) + "<h3>SQL Server 2016</h3>" + _sql(
    "13.0.6500.1|SP3|GDR|KB5136000|December 08, 2026", "13.0.6300.2|SP3|Service Pack|KB5003279|September 15, 2021", "13.0.5026.0|SP2|Service Pack|KB4052908|April 24, 2018",
    "13.0.1742.0|RTM|GDR|KB4019088|August 08, 2017", "13.0.1728.2|RTM|CU3|KB3210111|December 16, 2016", "13.0.1601.5|RTM|RTM|NA|June 01, 2016",
)

SHAREPOINT = "".join(
    f"## SharePoint {chapter} update history\n\n" + _table("**Package Name**|**KB Number**|**Version**|**Release Date**", *rows)
    for chapter, rows in {
        "Server Subscription Edition": [f"SharePoint Server Subscription Edition|[KB 5002953]({HELP}5002953)|16.0.20326.20440|December 8, 2026"],
        "2019": [f"SharePoint Server 2019  SharePoint Server 2019 MUI/language patch|[KB 5002754]({HELP}5002754)[KB 5002753]({HELP}5002753)|16.0.10417.20037|July 21, 2025", f"SharePoint Server 2019|[KB 4461513]({HELP}4461513)|16.0.10338.12107|November 2018"],
        "2016": [f"SharePoint Server 2016  SharePoint Server 2016 MUI/language patch|[KB 4018293]({HELP}4018293)[KB 4011687]({HELP}4011687)|16.0.4666.1002  16.0.4666.1000|March 2018"],
    }.items()
)

OFFICE_FIXES = """# Release notes

## December 8, 2026

Current Channel: Version 2611 (Build 20625.20206)
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): Version 2611 (Build 20625.20202)
Office LTSC 2024 Volume Licensed: Version 2408 (Build 17932.21216)

### Excel

- [CVE-2099-0101](https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2099-0101)

## August 11, 2026

Current Channel: Version 2607 (Build 20228.20190)
Semi-Annual Enterprise Channel: Version 2508 (Build 19127.20730)
Office LTSC 2024 Volume Licensed: Version 2408 (Build 17932.20910)

### Word

- [CVE-2099-0102](https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2099-0102)

## July 14, 2026

Semi-Annual Enterprise Channel: Version 2508 (Build 19127.20730)
Semi-Annual Enterprise Channel: Version 2408 (Build 17928.20604)

### Word

- [CVE-2099-0103](https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2099-0103)
"""
OFFICE_BUILDS = "## Version History\n\n" + _table(
    "**Year**|**Release Date**|**Current Channel**|**Semi-Annual Enterprise Channel**|-",
    "2026|December 24|[Version 2612 (Build 20729.20116)](x#y)||", "2026|December 08|[Version 2611 (Build 20625.20206)](x#y)|[Version 2611 (Build 20625.20202)](x#y)|", "2026|November 17|[Version 2611 (Build 20625.20108)](x#y)||",
    "2026|August 11|[Version 2607 (Build 20228.20190)](x#y)|[Version 2508 (Build 19127.20752)](x#y)|", "2026|July 14||[Version 2508 (Build 19127.20730)](x#y)|",
)


def update(products_: list[str], kb: str = "", build: str = "", kind: str = "Security Update", replaces: str = "", restart: str = "Yes") -> dict[str, Any]:
    out: dict[str, Any] = {"Type": 2, "Description": {"Value": kb or "Release Notes"}, "SubType": kind, "ProductID": products_, "RestartRequired": {"Value": restart} if restart else {}}
    if build:
        out["FixedBuild"] = build
    if replaces:
        out["Supercedence"] = replaces
    return out


def flaw(cve: str, *updates: dict[str, Any], affected: list[str] | None = None, attacked: str = "No", answers: tuple[str, ...] = (), mitigation: str = "", day: str = "2026-12-08") -> dict[str, Any]:
    named = affected if affected is not None else [p for u in updates for p in u["ProductID"]]
    remedies = [*updates, *([{"Type": 1, "Description": {"Value": mitigation}, "ProductID": []}] if mitigation else [])]
    return {
        "CVE": f"CVE-{cve}", "Title": {"Value": f"Flaw {cve}"}, "Remediations": remedies, "ProductStatuses": [{"Type": 3, "ProductID": named}],
        "Notes": [{"Title": "Tag", "Type": 7, "Value": "Windows Kernel"}, *({"Title": "FAQ", "Type": 4, "Value": f"<p>{a}</p>"} for a in answers)],
        "Threats": [{"Type": 1, "Description": {"Value": f"Publicly Disclosed:No;Exploited:{attacked};Latest Software Release:Exploitation More Likely"}}],
        "RevisionHistory": [{"Number": "1.0", "Date": f"{day}T08:00:00", "Description": {"Value": "Information published."}}],
    }


def document(identifier: str, month: str, *flaws: dict[str, Any], changed: str = "2026-12-20T01:00:00") -> dict[str, Any]:
    """A monthly document. The names of the products are their ids as well."""
    names = {p for f in flaws for r in [*f["Remediations"], *f["ProductStatuses"]] for p in r["ProductID"]}
    return {
        "DocumentTracking": {"Identification": {"ID": {"Value": identifier}}, "InitialReleaseDate": f"{month}-08T08:00:00", "CurrentReleaseDate": changed},
        "ProductTree": {"FullProductName": [{"ProductID": n, "Value": n} for n in sorted(names)]}, "Vulnerability": list(flaws),
    }


def index(*documents: dict[str, Any]) -> bytes:
    values = [{"ID": d["DocumentTracking"]["Identification"]["ID"]["Value"], "DocumentTitle": "Security Updates", "CurrentReleaseDate": d["DocumentTracking"]["CurrentReleaseDate"] + "Z"} for d in documents]
    return json.dumps({"value": [*values, {"ID": "2001-Sep", "DocumentTitle": "Mariner Release Notes", "CurrentReleaseDate": "2026-12-01T00:00:00Z"}]}).encode()


S25, S22, S16 = "Windows Server 2025", "Windows Server 2022", "Windows Server 2016"
DECEMBER = document(
    "2026-Dec", "2026-12",
    flaw("2099-0001", update([S25], "5134635", "10.0.26100.34029", replaces="5131080"), update([S25], "5134633", "10.0.26100.33917", "Security Hotpatch Update", restart="No"), attacked="Yes", mitigation="Only servers with the role are affected."),
    flaw("2099-0002", update([S25], "5134635", "10.0.26100.34029"), answers=("Are there additional steps I need to take to be protected? Yes. Set the policy.",)),
    flaw("2099-0009", update(["azl3 curl 8.1-1 on Azure Linux 3.0"], "", "8.1-2")),
)
NOVEMBER = document(
    "2026-Nov", "2026-11",
    flaw("2099-0003", update([S25], "5135386", "10.0.26100.33812", restart="Maybe"), update([S25], "5131077", "10.0.26100.33730", "Security Hotpatch Update", restart="No"), day="2026-11-10"),
    flaw("2099-0004", update([S25], "5131080", "10.0.26100.33822"), day="2026-11-10"),
)


def site_pages() -> dict[str, bytes]:
    """The addresses that the lists windows-updates and microsoft-flaws ask for."""
    out = {health.BASE + page + health.QUERY: text.encode() for page, text in PAGES.items()}
    out[health.NOTES_URL] = NOTES.encode()
    out[months.INDEX_URL] = index(NOVEMBER, DECEMBER)
    out.update({months.DOCUMENT_URL + d["DocumentTracking"]["Identification"]["ID"]["Value"]: json.dumps(d).encode() for d in (NOVEMBER, DECEMBER)})
    out.update({products.EXCHANGE_URL: EXCHANGE.encode(), products.SQL_URL: SQL.encode(), products.SHAREPOINT_URL: SHAREPOINT.encode(), products.OFFICE_FIXES_URL: OFFICE_FIXES.encode(), products.OFFICE_BUILDS_URL: OFFICE_BUILDS.encode()})
    for channel in products.CHANNELS:
        releases = [
            {"release-date": "2026-11-10", "release-version": f"{channel}.9", "runtime": {"version": f"{channel}.9"}, "cve-list": [{"cve-id": "CVE-2099-0301"}]},
            {"release-date": "2025-11-11", "release-version": f"{channel}.0", "runtime": {"version": f"{channel}.0"}, "cve-list": []},
        ]
        out[products.DOTNET_URL.format(channel)] = json.dumps({"releases": releases}).encode()
    return out


def make_small(monkeypatch: Any) -> None:
    """The excerpts are far below the sizes that the real pages have."""
    monkeypatch.setattr(months, "LEAST", 1)
    monkeypatch.setattr(health, "LEAST", dict.fromkeys(health.LEAST, 1))
    monkeypatch.setattr(products, "LEAST", dict.fromkeys(products.LEAST, 1))
