import json,glob,sys
sys.path.insert(0,"/home/user/vscan/pipeline")
from vforge.htmltext import body_to_text
for m in glob.glob("live/cache/http/*.meta.json"):
    d=json.load(open(m))
    if "vulnerabilities_24" in d["url"]:
        b=open(m.replace(".meta.json",".body"),"rb").read()
        t=body_to_text(b,d["content_type"]); print(d["url"],len(b),len(t),"position of CVE-2021-44790:",t.find("CVE-2021-44790"))
