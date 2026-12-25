import sys,os,re,json,collections
import xml.etree.ElementTree as ET
R=sys.argv[1]; G=sys.argv[2]
XS="{http://www.w3.org/2001/XMLSchema}"
live={}; dep={}
ver=None
for f in sorted(os.listdir(R)):
    if not f.endswith("-definitions-schema.xsd"): continue
    plat=f.replace("-definitions-schema.xsd","")
    root=ET.parse(os.path.join(R,f)).getroot()
    v=root.attrib.get("version")
    if plat=="oval": ver=v
    for e in root.findall(XS+"element"):
        n=e.attrib.get("name","")
        if not n.endswith("_test"): continue
        if e.attrib.get("substitutionGroup","").split(":")[-1]!="test": continue
        d=False
        for ai in e.iter(XS+"appinfo"):
            for x in ai.iter():
                if x.tag.split("}")[-1]=="deprecated_info": d=True
        (dep if d else live)[plat+":"+n[:-5]]=1
print("schema version attr",ver,"total",len(live)+len(dep),"deprecated",len(dep),"live",len(live))
print("platform live counts",collections.Counter(k.split(":")[0] for k in live).most_common())
print("platform schemas",sorted({k.split(":")[0] for k in list(live)+list(dep)}))
C=json.load(open(G+"/data/catalogue.json"))
print("catalogue types",len(C),collections.Counter(c["tier"] for c in C))
ref=set()
bad=[]
for c in C:
    for o in c["oval"]:
        ref.add(o)
        if o not in live: bad.append((c["id"],c["name"],o,"DEPRECATED" if o in dep else "NOT FOUND"))
print("catalogue references",len(ref),"distinct; in live",len(ref&set(live)),"; bad:",bad)
print("generic/derived types without any live oval ref:",[(c["id"],c["name"]) for c in C if c["tier"] in("generic","derived") and not any(o in live for o in c["oval"])])
print("types with empty oval:",[(c["id"],c["name"],c["tier"]) for c in C if not c["oval"]])
print("unreferenced live",len(set(live)-ref), sorted(set(live)-ref))
