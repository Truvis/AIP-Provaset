import json,sys
for c in sys.argv[1:]:
    d=json.load(open(f"live/{c}/evidence/e01.json"))
    for a in d["containers"]["cna"]["affected"]: print(c,a.get("vendor"),"|",a.get("product"),"|",a.get("defaultStatus"),json.dumps(a.get("versions"))[:600])
    r=json.load(open(f"live/{c}/evidence/e04.json"))
    for a in r.get("affected_release") or []:
        if "Linux" in a["product_name"]: print("   AR",a["product_name"],a.get("package"),a.get("advisory"))
    for a in r.get("package_state") or []:
        if "Linux" in a["product_name"]: print("   PS",a["product_name"],a.get("package_name"),a.get("fix_state"))
