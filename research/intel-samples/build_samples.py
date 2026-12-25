#!/usr/bin/env python3
"""Builds the three sample records of intel.md from the downloaded sources.

Usage: python3 -I build_samples.py <folder with dl/ and work/> <output folder>

What is a fact from a feed is read from the feed. What a person or an agent took from
a page stands in CLAIMS below with the exact words, and the script refuses a claim whose
words are not in the saved page. Nothing here was read by a second person, so every claim
says "reviewed_by": null and would not be released.
"""
import csv, gzip, json, re, sys
from datetime import date
from pathlib import Path

root, out = Path(sys.argv[1]), Path(sys.argv[2])
dl, pages = root / "dl", root / "dl" / "pages"
READ_ON = "2026-12-25"


def norm(text):
    return re.sub(r"\s+", " ", text).replace(" ,", ",").replace(" .", ".").strip().lower()


def page(name):
    return norm((pages / f"{name}.txt").read_text(errors="replace"))


KEV_DOC = json.loads((dl / "kev.json").read_text())
KEV = {v["cveID"]: v for v in KEV_DOC["vulnerabilities"]}
EU = {v["cveId"]: v for v in json.loads((dl / "euvd_kev.json").read_text())}
SSVC = {}
for line in (root / "work" / "cve_facts.jsonl").open():
    fact = json.loads(line)
    if "ssvc" in fact:
        SSVC["CVE-" + fact["id"]] = fact["ssvc"]
EPSS = {}
with gzip.open(dl / "epss.csv.gz", "rt") as handle:
    head = dict(p.split(":", 1) for p in handle.readline().strip("#\n").split(","))
    for row in csv.DictReader(handle):
        EPSS[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
CTID = [r for r in csv.DictReader((dl / "ctid_kev.csv").open(errors="replace"))]
MSF = json.loads((dl / "msf.json").read_text())
EDB = Path("/tmp/claude-0/s/972188543131/scratchpad/07-exploit-intel-and-technical-detail-sources/edb/files_exploits.csv")
ATTACK = json.loads((dl / "attack.json").read_text())["objects"]
BY = {o["id"]: o for o in ATTACK}


def ext(o):
    return o["external_references"][0]["external_id"]


TECH = {ext(o): o for o in ATTACK if o["type"] == "attack-pattern"}
STRAT = {}
for o in ATTACK:
    if o["type"] == "relationship" and o["relationship_type"] == "detects":
        STRAT.setdefault(o["target_ref"], []).append(BY[o["source_ref"]])

# claim: page, publisher, date, url, first-hand or repeated, words, what they say
CLAIMS = {
    "CVE-2023-46604": [
        dict(page="aw", publisher="Arctic Wolf Labs", published="2023-11-03", hand="first",
             url="https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/",
             signal="confirmed_compromise", observed_since="2023-10-10", ransomware=True,
             quote="Arctic Wolf Labs has observed active exploitation in the wild as of October 10, 2023 for CVE-2023-46604, a RCE vulnerability in Apache ActiveMQ."),
        dict(page="trend", publisher="Trend Micro", published="2023-11-20", hand="first",
             url="https://www.trendmicro.com/en_us/research/23/k/cve-2023-46604-exploited-by-kinsing.html",
             signal="confirmed_compromise", about="Linux",
             quote="We uncovered the active exploitation of the Apache ActiveMQ vulnerability CVE-2023-46604 to download and infect Linux systems with the Kinsing malware (also known as h2miner) and cryptocurrency miner."),
        dict(page="r7_amq", publisher="Rapid7", published="2023-11-01", hand="first", link_only=True,
             url="https://www.rapid7.com/blog/post/2023/11/01/etr-suspected-exploitation-of-apache-activemq-cve-2023-46604/",
             signal="confirmed_compromise", observed_since="2023-10-27", ransomware=True,
             quote="Based on the ransom note and available evidence, we attribute the activity to the HelloKitty ransomware family"),
    ],
    "CVE-2023-4911": [
        dict(page="aqua", publisher="Aqua Security", published="2023-11-03", hand="first",
             url="https://www.aquasec.com/blog/loony-tunables-vulnerability-exploited-by-kinsing/",
             signal="in_the_wild_attempts",
             quote="we have uncovered the threat actor’s manual efforts to manipulate the Looney Tunables vulnerability ( CVE-2023-4911 )"),
    ],
    "CVE-2024-6387": [],
}
NAMED = {
    "CVE-2023-46604": [
        dict(kind="ransomware", name="TellYouThePass", says="similar", publisher="Arctic Wolf Labs", page="aw",
             url="https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/",
             published="2023-11-03", quote="Binary analysis of the ransomware payload identified similarities with the TellYouThePass ransomware variant."),
        dict(kind="malware", name="Kinsing", says="exploited", publisher="Trend Micro", page="trend", attack_id="S0599",
             url="https://www.trendmicro.com/en_us/research/23/k/cve-2023-46604-exploited-by-kinsing.html",
             published="2023-11-20", quote="Kinsing exploitation of CVE-2023-46604"),
        dict(kind="ransomware", name="HelloKitty", says="attributed", publisher="Rapid7", page="r7_amq", link_only=True,
             url="https://www.rapid7.com/blog/post/2023/11/01/etr-suspected-exploitation-of-apache-activemq-cve-2023-46604/",
             published="2023-11-01", quote="we attribute the activity to the HelloKitty ransomware family"),
        dict(kind="actor", name="Andariel", says="researched", publisher="FBI, CISA and partners", page="aa24207a", attack_id="G0138",
             url="https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-207a", published="2024-07-25",
             quote="CVEs researched include:", also="CVE-2023-46604 – Apache ActiveMQ"),
    ],
    "CVE-2023-4911": [
        dict(kind="actor", name="Kinsing", says="exploited", publisher="Aqua Security", page="aqua",
             url="https://www.aquasec.com/blog/loony-tunables-vulnerability-exploited-by-kinsing/", published="2023-11-03",
             quote="This marks the first documented instance of such an exploit, to the best of our knowledge."),
    ],
    "CVE-2024-6387": [],
}
HUNT = {
    "CVE-2023-46604": [
        dict(text="The Java process of the broker fetches an XML file over HTTP from an address it has never used.",
             look_in=["Outgoing connections of the broker", "Proxy log"], page="amq", publisher="Apache ActiveMQ",
             url="https://activemq.apache.org/news/cve-2023-46604",
             quote="to load a malicious XML application configuration file from somewhere on the network via HTTP"),
    ],
    "CVE-2023-4911": [
        dict(text="A program with the setuid bit is started while GLIBC_TUNABLES is set in its environment. Normal use is rare.",
             look_in=["auditd: execve with environment", "Process monitoring"], file="rh-cve-2023-4911.json", publisher="Red Hat",
             url="https://access.redhat.com/security/cve/CVE-2023-4911",
             quote="any setuid program invoked with GLIBC_TUNABLES in the environment will be terminated immediately"),
    ],
    "CVE-2024-6387": [
        dict(text="Many entries that a login was not completed in time, from few addresses, over hours.",
             look_in=["Log of sshd (journald, /var/log/auth.log, /var/log/secure)"], page="qualys", publisher="Qualys", link_only=True,
             url="https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server",
             quote="can be identified by seeing many many lines of “Timeout before authentication” in the logs"),
    ],
}


def checked(claim):
    """The words of a claim, only when they stand in the saved source."""
    text = page(claim["page"]) if "page" in claim else norm((dl / claim["file"]).read_text())
    for words in (claim["quote"], claim.get("also")):
        if words and norm(words) not in text:
            raise SystemExit(f"words not found in the saved page: {words[:80]}")
    c = {k: v for k, v in claim.items() if k not in ("page", "file", "also", "link_only") and v is not None}
    if claim.get("link_only"):
        del c["quote"]
        c["shown_as"] = "link only"
    c.update(read_on=READ_ON, by="agent", reviewed_by=None)
    return c


LOOKED = {
    "CVE-2024-6387": [
        dict(page="trend_reg", publisher="Trend Micro", published="2024-07-17", says="no_sign",
             url="https://www.trendmicro.com/en_us/research/24/g/cve-2024-6387-and-cve-2024-6409.html",
             quote="internal telemetry we did not notice any trend change for CVE-2024–6387"),
    ],
}

ROLE = {"exploitation_technique": "way_in", "primary_impact": "first_effect", "secondary_impact": "later_effect"}


def techniques(cve):
    rows = []
    for r in CTID:
        if r["capability_id"] != cve:
            continue
        tid, t = r["attack_object_id"], TECH[r["attack_object_id"]]
        linux = bool({"Linux", "Containers"} & set(t.get("x_mitre_platforms", [])))
        rows.append(dict(id=tid, name=t["name"], role=ROLE[r["mapping_type"]], for_linux=linux,
                         source="ctid-kev-attack", source_version=r["mapping_framework_version"], attack_version=r["attack_version"]))
    if not rows and cve == "CVE-2023-4911":
        rows.append(dict(id="T1068", name=TECH["T1068"]["name"], role="way_in", for_linux=True, source="provaset",
                         why="CISA: allowing a local attacker to execute code with elevated privileges", reviewed_by=None))
    order = list(ROLE.values())
    return sorted(rows, key=lambda x: (order.index(x["role"]), x["id"]))


def logs(techs):
    seen, rows = set(), []
    for t in techs:
        if not t["for_linux"]:
            continue
        for strategy in STRAT.get(TECH[t["id"]]["id"], []):
            for ref in strategy.get("x_mitre_analytic_refs", []):
                a = BY[ref]
                if "Linux" not in a.get("x_mitre_platforms", []) or ext(a) in seen:
                    continue
                seen.add(ext(a))
                rows.append(dict(technique=t["id"], analytic=ext(a), strategy=ext(strategy), source="attack-20.2",
                                 log_sources=[dict(component=BY[x["x_mitre_data_component_ref"]]["name"], name=x["name"], channel=x["channel"])
                                              for x in a.get("x_mitre_log_source_references", [])]))
    return rows


for cve in CLAIMS:
    statements = []
    if cve in KEV:
        k = KEV[cve]
        statements.append(dict(source="cisa-kev", publisher="CISA", hand="authority", signal="attempts_or_success", listed_on=k["dateAdded"],
                               cisa_due=k["dueDate"], ransomware={"Known": "known", "Unknown": "not_known_to_source"}[k["knownRansomwareCampaignUse"]],
                               forensic_triage=k["forensicTriage"] == "Yes", url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}",
                               feed_time=KEV_DOC["dateReleased"], by="feed"))
    if "eukev_kev" in EU.get(cve, {}).get("sources", []):
        statements.append(dict(source="euvd-kev", publisher="EU CSIRTs network, through ENISA", hand="authority", signal="attempts_or_success",
                               listed_on=EU[cve]["dateAdded"], url=f"https://euvd.enisa.europa.eu/vulnerability/{EU[cve]['euvdId']}", by="feed"))
    statements += [checked(c) for c in CLAIMS[cve]]
    exploits = [dict(collection="Metasploit", name=m["path"].rsplit("/", 1)[1], disclosed=m["disclosure_date"], kind=m["type"])
                for m in MSF.values() if cve in m.get("references", [])]
    with EDB.open(errors="replace") as handle:
        exploits += [dict(collection="Exploit-DB", name=r["id"], published=r["date_published"], verified=r["verified"] == "1")
                     for r in csv.DictReader(handle) if cve in (r["codes"] or "").split(";")]
    s = SSVC.get(cve)
    if s and s["Exploitation"] == "poc":
        exploits.append(dict(collection="CISA assessment", name="poc", published=s["ts"]))
    techs = techniques(cve)
    record = dict(
        id=cve, built_on=READ_ON,
        status="exploited" if statements else "exploit_public" if exploits else "none_stated",
        observed_since=min((x["observed_since"] for x in statements if x.get("observed_since")), default=None),
        reported_since=min((x["published"] for x in statements if x.get("published")), default=None),
        listed_since=min((x["listed_on"] for x in statements if x.get("listed_on")), default=None),
        ransomware="known" if any(x.get("ransomware") in (True, "known") for x in statements) else "not_known_to_source" if statements else None,
        statements=statements, looked=[checked(c) for c in LOOKED.get(cve, [])],
        named=[checked(n) for n in NAMED[cve]], exploits=exploits,
        ssvc=dict(exploitation=s["Exploitation"], automatable=s["Automatable"], technical_impact=s["Technical Impact"], assessed_on=s["ts"], source="cisa-vulnrichment") if s else None,
        epss=dict(score=EPSS[cve][0], percentile=EPSS[cve][1], model=head["model_version"], date=head["score_date"][:10], source="first-epss", shown=False,
                  why="No written answer from FIRST yet"),
        techniques=techs, log_sources=logs(techs), hunts=[checked(h) for h in HUNT[cve]],
        read=[dict(source="cisa-kev", as_of=KEV_DOC["dateReleased"][:10], names_it=cve in KEV),
              dict(source="euvd-kev", as_of=READ_ON, names_it="eukev_kev" in EU.get(cve, {}).get("sources", [])),
              dict(source="cisa-vulnrichment", as_of=READ_ON, assessed=bool(s)),
              dict(source="ctid-kev-attack", as_of="2025-07-28", names_it=any(r["capability_id"] == cve for r in CTID))])
    date.fromisoformat(record["built_on"])
    (out / f"{cve}.json").write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n")
    print(cve, record["status"], record["observed_since"], record["listed_since"], record["ransomware"], len(statements), len(record["named"]),
          [t["id"] + ("" if t["for_linux"] else "!") for t in techs], len(record["log_sources"]), exploits)
