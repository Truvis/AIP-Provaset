import json,sys
for c in ("CVE-2024-7347","CVE-2023-44487"):
    b=json.load(open(f"live/{c}/evidence/bundle.json"))
    tot=0
    for i in b["items"]:
        print(c,i["id"],i["kind"],i["status"],i.get("text_chars"),i.get("truncated"),i["url"][:90],i.get("error","")[:100])
        tot+=i.get("text_chars") or 0
    print("TOTAL",tot)
    d=json.load(open(f"live/{c}/evidence/e01.json"))
    print(json.dumps(d["containers"]["cna"]["affected"],indent=0)[:1800])
