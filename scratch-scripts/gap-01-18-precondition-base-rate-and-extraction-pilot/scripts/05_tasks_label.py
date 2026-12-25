import json,sys,re,os
S=sys.argv[1]
dig={d["cve"]:d for d in json.load(open(S+"/work/digest.json"))}
meta={m["cve"]:m for m in json.load(open(S+"/work/adv_meta.json"))}
CUE=re.compile(r"workaround|mitigat|configur|enabled|disabled|by default|only if|only when|affected if|vulnerable if|not affected|not vulnerable|pre-?condition|pre-?requisite|exposed|registry|determine whether",re.I)
def focus(t,cve,cap=14000):
    t=re.sub(r"\n{3,}","\n\n",t)
    if len(t)<=cap: return t
    keep=[(0,2500)]
    for m in re.finditer(re.escape(cve),t,re.I):
        keep.append((max(0,m.start()-1500),min(len(t),m.end()+3500)))
    if len(keep)==1:
        for m in CUE.finditer(t): keep.append((max(0,m.start()-500),min(len(t),m.end()+900)))
    else:
        for m in CUE.finditer(t):
            keep.append((max(0,m.start()-300),min(len(t),m.end()+600)))
    keep.sort(); merged=[]
    for a,b in keep:
        if merged and a<=merged[-1][1]+50: merged[-1]=(merged[-1][0],max(merged[-1][1],b))
        else: merged.append((a,b))
    out=[];tot=0
    # prioritise: first window, then CVE windows are already merged; simple cap in order
    for a,b in merged:
        seg=t[a:b]
        if tot+len(seg)>cap: seg=seg[:max(0,cap-tot)]
        if seg: out.append(seg); tot+=len(seg)
        if tot>=cap: break
    return "\n[...]\n".join(out)
n=0
with open(S+"/llm/tasks/label.jsonl","w") as f:
    for cve,d in dig.items():
        m=meta[cve]; q=m.get("q")
        adv=open(S+"/adv/text/"+cve+".txt").read() if os.path.exists(S+"/adv/text/"+cve+".txt") else ""
        rec="CVE: %s\nCNA: %s\nAFFECTED: %s\nDESCRIPTION: %s\n"%(cve,d["cna"],json.dumps(d["affected"])[:800],d["desc"][:4000])
        for fld in ("configurations","workarounds","solutions"):
            if d[fld]: rec+="CNA %s FIELD: %s\n"%(fld.upper()," | ".join(d[fld])[:3000])
        if q in ("struct_ok","gen_ok_cve","gen_ok_nocve") and len(adv)>=200:
            src={"msrc":"Microsoft MSRC Security Update Guide API (FAQ, mitigation and workaround articles)","cisco":"Cisco CSAF document notes","pan":"Palo Alto Networks advisory JSON"}.get(m["kind"],"vendor or project web page")
            note="" if q!="gen_ok_nocve" else " NOTE: this page does not mention the CVE identifier; judge whether it is about this CVE."
            user=rec+"\nADVISORY SOURCE TYPE: %s. URL: %s%s\n<advisory>\n%s\n</advisory>\n\nReturn the JSON object now."%(src,m.get("url"),note,focus(adv,cve))
        else:
            user=rec+"\nNo advisory text could be fetched for this CVE.\n\nReturn the JSON object now."
        f.write(json.dumps({"id":cve,"user":user})+"\n"); n+=1
print(n)
import statistics
L=[len(json.loads(l)["user"]) for l in open(S+"/llm/tasks/label.jsonl")]
print("chars median",statistics.median(L),"mean",sum(L)/len(L),"max",max(L),"total",sum(L))
