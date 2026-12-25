import copy, json, os, sys
sys.path.insert(0, "/home/user/vscan/pipeline/tests")
from conftest import *  # noqa
from conftest import run_stages
from test_extract import ScriptedBackend, authored
from vforge.assemble import assemble
def test_x(work, scope):
    cve = "CVE-2021-23017"
    d = authored(cve, "a"); d["exposure"]["expr"] = f'({d["exposure"]["expr"]}) && !("nginx-core" in pkg && pkg["nginx-core"].version < "1.18.0-6.1")'
    run_stages(work, scope, cve, "extract", backend=ScriptedBackend(copy.deepcopy(d), copy.deepcopy(d)))
    r = assemble(work, cve, scope=scope, vscan_bin=os.environ["ADV_VSCAN"], require_vscan=True)
    (Path(os.environ["ADV_OUT"]) / "verexpr.json").write_bytes((work / cve / "detection" / f"{cve}.json").read_bytes())
    print(":: assembled", r["status"], r["vscan"]["status"])
