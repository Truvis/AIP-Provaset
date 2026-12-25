import json,sys,re
S=sys.argv[1]; a=int(sys.argv[2]); b=int(sys.argv[3])
items=json.load(open(S+"/gtb/items.json"))
CUE=re.compile(r"configur|enabled|disabled|by default|only if|only when|affected if|vulnerable if|not affected|not vulnerable|pre-?condition|workaround|mitigat|required|exposed|registry|must be|need to be|needs to be|is not exploitable|if the",re.I)
def view(i):
    t=i["text"]; v=i["vendor"]
    t=re.sub(r"[ \t]+"," ",t)
    if len(t)<=800: return t
    out=[t[:230]]
    # sentences with cues
    segs=re.split(r"(?<=[.:!?])\s+|\n+",t[230:])
    tot=0
    for s in segs:
        if CUE.search(s) and len(s)>15:
            s=s.strip()[:330]
            out.append("· "+s); tot+=len(s)
            if tot>800: break
    return "\n".join(out)
for n,i in enumerate(items[a:b],start=a):
    print("### %d %s (%d chars)"%(n,i["id"],len(i["text"])))
    print(view(i)); print()
