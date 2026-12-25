"""Adversarial probes. Prints what happens; asserts nothing about right or wrong."""
import copy, json, os, sys, subprocess
from pathlib import Path
import pytest
sys.path.insert(0, "/home/user/vscan/pipeline/tests")
from conftest import *  # noqa
from conftest import FixtureFetcher, run_stages, CVES, FIXTURES, git, seed_http_cache
from test_extract import ScriptedBackend, authored
from vforge.extract import extract, validate_draft, compare_drafts, accept_run
from vforge.assemble import assemble
from vforge.publish import publish
from vforge.research import research, load_evidence
from vforge.rows import rows
from vforge.catalogue import load_catalogue
from vforge.prompt import build_user_message
from vforge.util import read_json, write_json
from vforge import config
VSCAN = os.environ["ADV_VSCAN"]
KW = dict(model="claude-opus-5-6", effort="medium", max_tokens=16000)

def show(*a): print("::", *a)

def test_A_version_in_expr(work, scope):
    cve = "CVE-2021-23017"
    run_stages(work, scope, cve, "rows")
    d = authored(cve, "a")
    base = d["exposure"]["expr"]
    show("base", base)
    docs = load_evidence(work, cve).documents()
    cat = load_catalogue()
    for extra in ('pkg["nginx"].version < "1.20.1"', 'nginx.version == "1.18.0"', '!nginx.version.startsWith("1.2")',
                  '"nginx" in pkg && pkg["nginx"].version.matches("^1[.]1[0-8]")', 'os.version_id == "11"'):
        x = copy.deepcopy(d); x["exposure"]["expr"] = f'({base}) && ({extra})'
        clean, problems = validate_draft(x, docs, cat)
        show(extra, "->", "ACCEPTED" if clean else problems)
    x = copy.deepcopy(d)
    x["requires"].append({"fact": "product", "name": "nginx", "path": None, "format": None, "key": None})
    x["exposure"]["expr"] = f'({base}) && product["nginx"].version < "1.20.1"'
    clean, problems = validate_draft(x, docs, cat)
    show("product version ->", "ACCEPTED" if clean else problems)

@pytest.mark.parametrize("extra", ['!(os.id == "debian" && "nginx-core" in pkg && pkg["nginx-core"].version.startsWith("1.18.0-6.1"))', '!pkg.exists(p, pkg[p].source == "nginx" && pkg[p].version.contains("+deb11"))', '!("nginx-core" in pkg && pkg["nginx-core"].version < "1.18.0-6.1+deb11u3")'])
def test_A2_version_in_expr_end_to_end(work, scope, extra):
    cve = "CVE-2021-23017"
    d = authored(cve, "a"); base = d["exposure"]["expr"]
    d["exposure"]["expr"] = f'({base}) && {extra}'
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(copy.deepcopy(d), copy.deepcopy(d)))
    st = read_json(work / cve / "extract" / "status.json"); show(extra, st["status"], st["reasons"][:3])
    if st["status"] != "agreed": return
    try:
        r = assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True); show("assemble", r["status"], r["vscan"]["status"])
    except Exception as e: show("assemble failed", str(e)[:600])

def test_B_kv_format(work, scope):
    cve = "CVE-2024-47176"
    a = authored(cve, "a"); b = copy.deepcopy(a)
    kv = [r for r in b["requires"] if r["fact"] == "kv"]; show("kv", kv)
    kv[0]["format"] = "equals" if kv[0]["format"] == "space" else "space"
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(a, b))
    st = read_json(work / cve / "extract" / "status.json"); show("status", st["status"], st["reasons"])
    ag = read_json(work / cve / "extract" / "agreement.json")
    show([f for f in ag["fields"] if f["field"] == "requires"])
    # and the wrong one alone, chosen as run a
    r = assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True); show(r["status"], r["vscan"]["status"])

def test_B2_kv_format_wrong_first(work, scope):
    cve = "CVE-2024-47176"
    a = authored(cve, "a"); b = copy.deepcopy(a)
    [r for r in a["requires"] if r["fact"] == "kv"][0]["format"] = "equals"
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(a, b))
    st = read_json(work / cve / "extract" / "status.json"); show("status", st["status"], st["reasons"])
    r = assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True); show(r["status"], r["vscan"]["status"])
    out = Path(os.environ["ADV_OUT"]); out.mkdir(exist_ok=True)
    (out / "wrongformat.json").write_bytes((work / cve / "detection" / f"{cve}.json").read_bytes())

def test_D_stale_quote(work, scope):
    cve = "CVE-2024-6387"
    run_stages(work, scope, cve, "extract")
    # research is run again; the page was edited since and no longer has the quote
    url = "https://www.openssh.com/txt/release-9.8"
    f = FixtureFetcher(extra={url: {"body": b"The vendor withdrew this statement. Nothing to see here any more.", "content_type": "text/plain"}})
    research(work, cve, fetcher=f, scope=scope, now=NOW)
    rows(work, cve, scope=scope)
    r = assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True)
    doc = read_json(work / cve / "detection" / f"{cve}.json")
    docs = load_evidence(work, cve).documents()
    from vforge.extract import quote_problem
    for c in [doc["exposure"], *doc["mitigations"]]:
        for e in c["evidence"]: show(e["url"], quote_problem(e["quote"], e["url"], docs))
    show("assemble", r["status"], [s for s in doc["provenance"]["sources"] if "openssh.com" in s["url"]])

def test_D2_edited_quote(work, scope, content_repo):
    clone, bare = content_repo
    cve = "CVE-2024-6387"
    run_stages(work, scope, cve, "extract")
    p = work / cve / "extract" / "extraction.json"
    x = read_json(p); x["output"]["exposure"]["evidence"][0]["quote"] = "Hosts with a firewall are not affected by this issue."; write_json(p, x)
    r = assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True); show("assemble after edit of extraction.json", r["status"])
    # now tamper the detection after assemble
    p = work / cve / "detection" / f"{cve}.json"
    d = read_json(p); d["applicability"]["rows"][0]["status"] = "not_affected"; d["applicability"]["rows"][0]["fixed"] = None; d["exposure"]["expr"] = 'garbage((('; write_json(p, d)
    res = publish(work, cve, repo=clone, pull_request=False)
    show("publish", res["branch"], res["pushed"])
    body = git(bare, "show", f"{res['branch']}:content/detections/{cve}.json")
    show("published expr", json.loads(body)["exposure"]["expr"], "| commit:", git(bare, "log", "-1", "--format=%b", res["branch"]).replace("\n", " "))
    from vforge.util import sha256_hex
    show("actual sha", sha256_hex(p.read_bytes()))

def test_I_vscan_bin_typo(work, scope):
    cve = "CVE-2024-6387"
    d = authored(cve, "a"); d["exposure"]["expr"] += ' && size(sshd["x"], 3) == true && sshd["a"] + 1 == "b"'
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(copy.deepcopy(d), copy.deepcopy(d)))
    st = read_json(work / cve / "extract" / "status.json"); show("status", st["status"], st["reasons"][:3])
    r = assemble(work, cve, scope=scope, vscan_bin="/no/such/vscan"); show("assemble", r["status"], r["vscan"])

def test_H_kev(work, scope):
    cve = CVES[0]
    class F(FixtureFetcher):
        def get(self, url, **k):
            if url == config.KEV_URL: raise __import__("vforge.fetch", fromlist=["FetchError"]).FetchError("http_status", "503", status=503)
            if url.startswith("https://access.redhat.com/hydra"): raise __import__("vforge.fetch", fromlist=["FetchError"]).FetchError("http_status", "503", status=503)
            return super().get(url, **k)
    research(work, cve, fetcher=F(), scope=scope, now=NOW)
    r = rows(work, cve, scope=scope)
    a = assemble(work, cve, scope=scope, rows_only=True, vscan_bin=VSCAN)
    doc = read_json(work / cve / "detection" / f"{cve}.json")
    show("kev", doc["kev"], "rhel rows", [x["id"] for x in doc["applicability"]["rows"] if x["distro"] == "rhel"], "report", {k: a[k] for k in ("status", "warnings", "problems")})
