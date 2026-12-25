import json,glob,sys
sys.path.insert(0,"/home/user/vscan/pipeline")
from vforge.feeds import cve
from vforge.scope import load_scope
from pathlib import Path
sc=load_scope(None)
for f in sorted(glob.glob("recs/*.json")):
    d=json.load(open(f)); 
    if "containers" not in d: print(f,"no record"); continue
    r=cve.parse_cve_record(d)
    print(f,[ (a.get("vendor"),a.get("product"),a.get("defaultStatus"),json.dumps(a.get("versions"))[:260]) for a in r.affected][:3])
    print("   ->",cve.product_rows(r,sc.product_matches(),"https://x"))
d={"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"F5","product":"nginx","versions":[{"status":"affected","version":"1.5.13","lessThan":"1.27.1","changes":[{"at":"1.26.2","status":"unaffected"}],"versionType":"semver"}]}]}}}
print("synthetic with changes ->",cve.product_rows(cve.parse_cve_record(d),sc.product_matches(),"https://x"))
