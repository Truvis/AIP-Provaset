import json,sys
for c in sys.argv[1:]:
    b=json.load(open(f"live/{c}/evidence/bundle.json"))
    print(c,"TOTAL",sum(i.get("text_chars") or 0 for i in b["items"]))
    for i in b["items"]:
        if i.get("text_chars") or i["status"]=="failed": print("  ",i["id"],i["kind"],i["status"],i.get("text_chars"),"TRUNC" if i.get("truncated") else "",i["url"][:100],i.get("error","")[:80])
