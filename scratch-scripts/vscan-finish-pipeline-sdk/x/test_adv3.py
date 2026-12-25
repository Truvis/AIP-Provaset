import copy, json, os, sys
import pytest
sys.path.insert(0, "/home/user/vscan/pipeline/tests")
from conftest import *  # noqa
from conftest import run_stages, git, FixtureFetcher
from test_extract import ScriptedBackend, authored
from test_model_sdk_wire import Wire, reply
from vforge.assemble import assemble
from vforge.publish import publish, pull_request_body
from vforge.extract import extract
from vforge.util import read_json
from vforge.catalogue import load_catalogue
from vforge.prompt import build_request
from vforge.model.anthropic_backend import AnthropicBackend
VSCAN = os.environ["ADV_VSCAN"]
def show(*a): print("::", *a)

def test_publish_without_lint(work, scope, content_repo):
    clone, bare = content_repo
    cve = "CVE-2024-6387"
    d = authored(cve, "a"); d["exposure"]["expr"] += ' && sshd["a"] + 1 == "b"'
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(copy.deepcopy(d), copy.deepcopy(d)))
    try: assemble(work, cve, scope=scope, vscan_bin=VSCAN); show("real scanner accepts")
    except Exception as e: show("with the real scanner:", str(e)[:260])
    r = assemble(work, cve, scope=scope, vscan_bin="/typo/vscan"); show("with a mistyped --vscan-bin:", r["status"], r["vscan"])
    res = publish(work, cve, repo=clone, pull_request=False)
    show("published", res["branch"], res["pushed"], res["notes"])

def test_two_runs_identical_body():
    w = Wire(reply(), reply())
    b = AnthropicBackend(w.client)
    docs = [{"id": "e01", "kind": "cve_record", "url": "https://x.example/", "text": "Description: a flaw. " * 50}]
    for s in (0, 1): b.complete(build_request("CVE-2099-0001", docs, load_catalogue(), model="claude-opus-5-6", effort="medium", max_tokens=16000, sample=s))
    show("identical bodies:", w.requests[0].content == w.requests[1].content, "user block has cache_control:", isinstance(json.loads(w.requests[0].content)["messages"][0]["content"], list))

def test_kv_none(work, scope):
    # one draft's kv format is wrong, the other's is right: the runs "agree"
    cve = "CVE-2024-47176"
    a = authored(cve, "a"); b = copy.deepcopy(a)
    [r for r in a["requires"] if r["fact"] == "kv"][0]["format"] = "equals"
    out = {}
    for name, first, second in (("wrong first", a, b), ("right first", b, a)):
        run_stages(work, scope, cve, "extract", backend=ScriptedBackend(copy.deepcopy(first), copy.deepcopy(second)))
        assemble(work, cve, scope=scope, vscan_bin=VSCAN, require_vscan=True)
        p = Path(os.environ["ADV_OUT"]) / (name.replace(" ", "-") + ".json"); p.write_bytes((work / cve / "detection" / f"{cve}.json").read_bytes())
        show(name, read_json(work / cve / "extract" / "status.json")["status"], p)
