import json,sys,glob,os,collections
D=sys.argv[1]
tot=collections.Counter()
for f in sorted(glob.glob(D+"/msrc/cvrf_*.json")):
    j=json.load(open(f)); mon=os.path.basename(f)[5:-5]
    c=collections.Counter()
    for v in j["Vulnerability"]:
        notes=v.get("Notes",[])
        c["all"]+=1
        if not any(n.get("Type")==8 and n.get("Title")=="Microsoft" for n in notes): continue
        c["ms"]+=1
        types={r.get("Type") for r in v.get("Remediations",[])}
        c["mit_or_wa"]+= bool(types & {0,1})
        c["wa0"]+= 0 in types; c["mit1"]+= 1 in types
        c["faq"]+= any(n.get("Type")==4 for n in notes)
    print(mon,os.path.getsize(f),dict(c)); tot.update(c)
print(dict(tot), round(100*tot["mit_or_wa"]/tot["ms"],2))
# show an example of remediation type naming
j=json.load(open(D+"/msrc/cvrf_2023-Oct.json"))
for v in j["Vulnerability"]:
    if v["CVE"]=="CVE-2023-36573":
        for r in v.get("Remediations",[]):
            if r.get("Type") in (0,1): print(r.get("Type"),(r.get("Description") or {}).get("Value","")[:400])
        print([ (n.get("Type"),n.get("Title")) for n in v.get("Notes",[])])
        print(v.get("RevisionHistory"))
        break
