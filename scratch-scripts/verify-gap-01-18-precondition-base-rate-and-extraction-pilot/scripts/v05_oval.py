import os,sys,re,collections
import xml.etree.ElementTree as ET
R=sys.argv[1]+"/repository"
NS={"o":"http://oval.mitre.org/XMLSchema/oval-definitions-5"}
# index tests -> element tag
tt={}
for root,_,files in os.walk(R+"/tests"):
    for f in files:
        m=re.match(r"oval_org\.cisecurity_tst_(\d+)\.xml",f)
        if m:
            e=ET.parse(os.path.join(root,f)).getroot()
            tt["oval:org.cisecurity:tst:"+m.group(1)]=e.tag
print("tests indexed",len(tt))
ddir=R+"/definitions/vulnerability"
n_all=0; n_j=0; fam=collections.Counter(); cfg=collections.Counter(); advs=set(); n_cisco=0; n_cfg=0
contrib_any=0
alltests=set(); advs_all=set(); vonly_adv=set()
for f in os.listdir(ddir):
    n_all+=1
    root=ET.parse(os.path.join(ddir,f)).getroot()
    md=root.find("o:metadata",NS)
    sub=md.find(".//o:submitted",NS)
    if sub is None: continue
    c=sub.find("o:contributor",NS)
    org=c.attrib.get("organization","") if c is not None else ""
    if "joval" in org.lower(): contrib_any+=1
    if org!="JovalCM.com": continue
    n_j+=1
    a=md.find("o:affected",NS); fm=a.attrib.get("family") if a is not None else None
    fam[fm]+=1
    if fm not in("ios","iosxe","asa"): continue
    n_cisco+=1
    trefs=[x.attrib["test_ref"] for x in root.iter("{http://oval.mitre.org/XMLSchema/oval-definitions-5}criterion")]
    nonver=[t for t in trefs if t in tt and "version" not in tt[t].split("}")[-1] and "version" not in tt[t]]
    adv=[r.attrib.get("ref_id") for r in md.findall("o:reference",NS) if r.attrib.get("ref_id","").lower().startswith("cisco-sa")]
    for x in adv[:1]: advs_all.add(x)
    if nonver:
        n_cfg+=1; cfg[sub.attrib.get("date","")[:4]]+=1
        for x in adv[:1]: advs.add(x)
        alltests.update(nonver)
    else:
        for x in adv[:1]: vonly_adv.add(x)
print("vuln defs total",n_all,"JovalCM",n_j,"any joval org",contrib_any,"families",fam.most_common())
print("cisco",n_cisco,"with non-version test",n_cfg,cfg,"advisories",len(advs),"unique nonversion tests",len(alltests))
print("all cisco advisories referenced",len(advs_all),"version-only advisories (not in cfg set)",len(vonly_adv-advs))
print("test types among nonversion:",collections.Counter(tt[t].split("}")[0].split("#")[-1]+":"+tt[t].split("}")[-1] for t in alltests))
