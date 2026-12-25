import os,sys,re,json,collections
import xml.etree.ElementTree as ET
S=sys.argv[1]; R=S+"/ovalrepo/repo/repository"
def strip(t): return t.split("}")[-1]
def load_dir(kind):
    idx={}
    for root,_,files in os.walk(os.path.join(R,kind)):
        for f in files:
            if f.endswith(".xml"):
                m=re.match(r"oval_org\.cisecurity_(\w+)_(\d+)\.xml",f)
                if m: idx["oval:org.cisecurity:%s:%s"%(m.group(1),m.group(2))]=os.path.join(root,f)
    return idx
tests=load_dir("tests"); objs=load_dir("objects"); states=load_dir("states"); vars_=load_dir("variables")
def el2d(e):
    d={"_tag":strip(e.tag),"_ns":e.tag.split("}")[0].split("#")[-1] if "#" in e.tag else ""}
    d.update(e.attrib)
    ch=[]
    for c in e:
        cd={"tag":strip(c.tag),"text":(c.text or "").strip()}
        cd.update(c.attrib); 
        sub=[{"tag":strip(g.tag),"text":(g.text or "").strip(),**g.attrib} for g in c]
        if sub: cd["children"]=sub
        ch.append(cd)
    d["children"]=ch
    return d
def get(idx,i):
    p=idx.get(i)
    if not p: return None
    return el2d(ET.parse(p).getroot())
out=[]
ddir=os.path.join(R,"definitions/vulnerability")
stat=collections.Counter()
for f in sorted(os.listdir(ddir)):
    txt=open(os.path.join(ddir,f),encoding="utf-8").read()
    if "JovalCM" not in txt: continue
    root=ET.fromstring(txt)
    ns={"o":"http://oval.mitre.org/XMLSchema/oval-definitions-5"}
    md=root.find("o:metadata",ns)
    sub=md.find(".//o:submitted",ns)
    date=sub.attrib.get("date","") if sub is not None else ""
    org=sub.find("o:contributor",ns).attrib.get("organization","") if sub is not None else ""
    if org!="JovalCM.com": stat["other_org"]+=1; continue
    refs=[r.attrib for r in md.findall("o:reference",ns)]
    fam=md.find("o:affected",ns).attrib.get("family") if md.find("o:affected",ns) is not None else None
    # criteria tree
    def walk(c):
        node={"op":c.attrib.get("operator","AND"),"comment":c.attrib.get("comment",""),"negate":c.attrib.get("negate","false"),"items":[]}
        for ch in c:
            t=strip(ch.tag)
            if t=="criteria": node["items"].append(walk(ch))
            elif t=="criterion":
                tid=ch.attrib["test_ref"]; T=get(tests,tid)
                item={"test":tid,"comment":ch.attrib.get("comment",""),"negate":ch.attrib.get("negate","false")}
                if T:
                    item["ttype"]=T["_ns"]+":"+T["_tag"]; item["check"]=T.get("check"); item["check_existence"]=T.get("check_existence"); item["tcomment"]=T.get("comment")
                    for c2 in T["children"]:
                        if c2["tag"]=="object":
                            O=get(objs,c2["object_ref"]); item["object"]=O["children"] if O else None; item["object_id"]=c2["object_ref"]
                        if c2["tag"]=="state":
                            St=get(states,c2["state_ref"]); item.setdefault("states",[]).append(St["children"] if St else None)
                node["items"].append(item)
            elif t=="extend_definition":
                node["items"].append({"extend":ch.attrib.get("definition_ref"),"comment":ch.attrib.get("comment","")})
        return node
    crit=walk(root.find("o:criteria",ns))
    out.append({"id":root.attrib["id"],"title":md.find("o:title",ns).text,"family":fam,"date":date,"refs":refs,"criteria":crit})
    stat[date[:4]]+=1
json.dump(out,open(S+"/work/oval_joval.json","w"))
print(len(out),stat)
tt=collections.Counter(); fam=collections.Counter()
def leaves(n):
    for it in n["items"]:
        if "items" in it: yield from leaves(it)
        else: yield it
ncfg=0
for d in out:
    fam[d["family"]]+=1
    types={l.get("ttype") for l in leaves(d["criteria"])}
    for t in types: tt[t]+=1
    if any(t and "version" not in t for t in types): ncfg+=1
print(fam); print(tt); print("defs with non-version test",ncfg)
