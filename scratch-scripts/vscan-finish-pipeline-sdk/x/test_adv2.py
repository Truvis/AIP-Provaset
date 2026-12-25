import copy, json, os, sys, traceback
from pathlib import Path
import pytest
sys.path.insert(0, "/home/user/vscan/pipeline/tests")
from conftest import *  # noqa
from conftest import FixtureFetcher, run_stages, CVES, FIXTURES, fixture_json
from test_extract import ScriptedBackend, authored
from vforge import config
from vforge.discover import discover
from vforge.run import run
from vforge.util import read_json, write_json
from vforge.research import research, load_evidence
from vforge.prompt import build_user_message
from vforge.fetch import HttpFetcher
KW = dict(model="claude-opus-5-6", effort="medium", max_tokens=16000)
def show(*a): print("::", *a)

def rec(cve, ref):
    d = copy.deepcopy(fixture_json(config.CVE_RECORD_URL.format(id="CVE-2024-6387")))
    d["cveMetadata"]["cveId"] = cve
    d["containers"]["cna"]["references"].append({"url": ref})
    return d

@pytest.mark.parametrize("ref", ["https://[x/", "https://nginx.org:99999/en/security_advisories.html", "https://nginx.org:abc/en/security_advisories.html", "https://www.openssh.com/txt/\u0001x", "https://www.openssh.com/txt/a\nb", "https://www.openssh.com/txt/%zz x"])
def test_E_run(work, scope, ref):
    bad = "CVE-2026-11111"
    f = FixtureFetcher(extra={config.CVE_RECORD_URL.format(id=bad): {"body": json.dumps(rec(bad, ref)).encode()}})
    try:
        s = run(work, source="ids", ids=[bad, "CVE-2021-23017"], scope=scope, fetcher=f, backend=None, rows_only=True, dry_run=True, **KW)
        show(repr(ref), s["counts"])
    except Exception as e:
        tb = traceback.extract_tb(e.__traceback__)
        show(repr(ref), "BATCH CRASHED", type(e).__name__, e, "| run.json written:", (work / "run.json").exists(), "|", [f"{Path(t.filename).name}:{t.lineno}" for t in tb][-6:])

def test_E2_delta(work, scope):
    bad = "CVE-2026-11111"
    log = [{"fetchTime": "2026-12-25T01:00:00.000Z", "new": [{"cveId": bad, "dateUpdated": "x"}], "updated": []}]
    f = FixtureFetcher(extra={config.CVE_RECORD_URL.format(id=bad): {"body": json.dumps(rec(bad, "https://[x/")).encode()}, config.DELTA_LOG_URL: {"body": json.dumps(log).encode()}})
    write_json(work / "state.json", {"delta_last_fetch_time": "2026-12-25T00:00:00.000Z"})
    for _ in range(2):
        try: show(discover(work, source="delta", scope=scope, fetcher=f))
        except Exception as e: show("discover crashed", type(e).__name__, e, [str(p.name) for p in work.iterdir()], [read_json(p) for p in work.glob("state*")])

def test_F_html():
    from vforge.htmltext import html_to_text
    show(sys.version)
    for h in ("<p>a<![foo[ b", "<p>a<![if !IE]>b<![endif]>c", "<![CDATA[x]]>y", "<!DOCTYPE html [<!ENTITY x>]><p>t", "<![ x", "<p>a<svg/>b<p>c", "<p>a<iframe src=x />b</p>rest of page", "<head><title>x</title><body>visible"):
        try: show(repr(h), "->", repr(html_to_text(h)))
        except BaseException as e: show(repr(h), "CRASH", type(e).__name__, e)

def test_E3_invalid_url():
    import httpx
    f = HttpFetcher(HostPolicy(), None, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="x")))
    for u in ("https://www.openssh.com/txt/\u0001x", "https://www.openssh.com/txt/a\nb"):
        try: show(f.get(u, max_bytes=1000, purpose="advisory"))
        except Exception as e: show(repr(u), type(e).__module__, type(e).__name__, e, isinstance(e, httpx.HTTPError))
    def redir(r): return httpx.Response(302, headers={"location": "https://www.openssh.com:99999/x"})
    f = HttpFetcher(HostPolicy(), None, transport=httpx.MockTransport(redir))
    try: f.get("https://www.openssh.com/txt/a", max_bytes=1000, purpose="advisory")
    except Exception as e: show("redirect to a bad port", type(e).__name__, e)

def test_C_prompt_drop():
    docs = [{"id": f"e{i}", "kind": "advisory", "url": f"https://www.debian.org/security/{i}", "text": f"DOC{i} " + "x" * 29000} for i in range(6)]
    docs.append({"id": "e9", "kind": "advisory", "url": "https://httpd.apache.org/security/x", "text": "DECISIVE: only hosts with option foo enabled are exposed."})
    m = build_user_message("CVE-2026-0001", docs)
    show("chars", len(m), "docs in prompt", [d["id"] for d in docs if d["text"][:5] in m], "decisive sent:", "DECISIVE" in m, "| any marker of omission:", any(w in m.lower() for w in ("omitted", "left out", "truncated", "cut")))
    from vforge.extract import quote_problem
    show("quote from an unsent document passes:", quote_problem("only hosts with option foo enabled are exposed", "https://httpd.apache.org/security/x", docs))
