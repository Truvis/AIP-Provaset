import copy, json, sys
from pathlib import Path
from jsonschema import Draft202012Validator as V
here = Path(sys.argv[1]); schema = json.loads((here / "intel.schema.draft.json").read_text()); V.check_schema(schema); v = V(schema)
docs = {p.stem: json.loads(p.read_text()) for p in sorted(here.glob("CVE-*.json"))}
for n, d in docs.items():
    e = [x.message[:200] for x in v.iter_errors(d)]; print(n, "valid" if not e else e)
def bad(name, cve, change):
    d = copy.deepcopy(docs[cve]); change(d); print("refused" if any(v.iter_errors(d)) else "ACCEPTED", "-", name)
bad("an actor without an address", "CVE-2023-4911", lambda d: d["named"][0].pop("url"))
bad("an actor without the words of the source", "CVE-2023-4911", lambda d: d["named"][0].pop("quote"))
bad("exploited without a statement", "CVE-2024-6387", lambda d: d.update(status="exploited"))
bad("a status 'not exploited'", "CVE-2024-6387", lambda d: d.update(status="not_exploited"))
bad("a statement next to 'none stated'", "CVE-2023-4911", lambda d: d.update(status="none_stated"))
bad("a link that is not https", "CVE-2023-46604", lambda d: d["statements"][2].update(url="http://example.org/"))
bad("no list of the sources that were read", "CVE-2024-6387", lambda d: d.update(read=[]))
