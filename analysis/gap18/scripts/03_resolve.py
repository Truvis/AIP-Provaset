import json,sys,collections,re
from urllib.parse import urlparse
S=sys.argv[1]
sample={s["cve"]:s for s in json.load(open(S+"/work/sample.json"))}
dig=json.load(open(S+"/work/digest.json"))
AGG=("nvd.nist.gov","packetstormsecurity.com","exploit-db.com","securityfocus.com","secunia.com","vupen.com","securitytracker.com","seclists.org","openwall.com","lists.fedoraproject.org","lists.debian.org","debian.org","security.gentoo.org","ubuntu.com","lists.opensuse.org","rhn.redhat.com","access.redhat.com","bugzilla.redhat.com","news.ycombinator.com","oval.cisecurity.org","us-cert.gov","cisa.gov","kb.cert.org","exchange.xforce.ibmcloud.com","marc.info","bleepingcomputer.com","theregister.com","security.netapp.com","vuldb.com","twitter.com","x.com","youtube.com","medium.com","osvdb.org","zerodayinitiative.com","tenable.com","rapid7.com","horizon3.ai","vicarius.io","vulncheck.com","wordfence.com","jvn.jp","redhat.com","suse.com","lists.apple.com","web.archive.org","archive.org","gist.github.com","attackerkb.com","securityweek.com","thehackernews.com","arstechnica.com","helpnetsecurity.com","darkreading.com","mandiant.com","cloud.google.com","unit42.paloaltonetworks.com","blog.talosintelligence.com","talosintelligence.com","labs.watchtowr.com","watchtowr.com","github.com/advisories","shadowserver.org","censys.com","greynoise.io","sentinelone.com","crowdstrike.com","huntress.com","projectdiscovery.io","securelist.com","trendmicro.com","fortiguardlabs","assetnote.io","securityonline.info","cert.","ssd-disclosure.com","full-disclosure","bugtraq","support.lenovo.com","security.snyk.io","snyk.io","huntr.","hackerone.com")
def is_agg(u):
    h=urlparse(u).netloc.lower()
    return any(a in (h+urlparse(u).path.lower()) for a in AGG)
def pick(d):
    c=d["cve"]; cna=d["cna"]; s=sample[c]
    refs=d["refs"]
    urls=[r["url"] for r in refs]
    if cna=="microsoft" or any("msrc.microsoft.com" in u for u in urls): return ("msrc","https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/"+c)
    for u in urls:
        m=re.search(r"CiscoSecurityAdvisory/(cisco-sa-[\w\-]+)",u)
        if m: return ("cisco",m.group(1))
    if cna=="palo_alto" or any("security.paloaltonetworks.com" in u for u in urls): return ("pan","https://security.paloaltonetworks.com/json/"+c)
    # KEV notes first non-NVD url
    cand=[]
    if s.get("kev_notes"):
        for u in re.findall(r"https?://[^\s;,]+",s["kev_notes"]):
            if "nvd.nist.gov" in u or "cisa.gov" in u: continue
            cand.append(("kevnote",u.rstrip(".")))
    for r in refs:
        if r["src"]=="cna" and "vendor-advisory" in r["tags"] and not is_agg(r["url"]): cand.append(("vendor-advisory",r["url"]))
    for r in refs:
        if r["src"]=="cna" and not is_agg(r["url"]) and "exploit" not in r["tags"]: cand.append(("cna-ref",r["url"]))
    for r in refs:
        if r["src"]!="cna" and "vendor-advisory" in r["tags"] and not is_agg(r["url"]): cand.append(("adp-vendor-advisory",r["url"]))
    for r in refs:
        if not is_agg(r["url"]): cand.append(("any-ref",r["url"]))
    for r in refs: cand.append(("fallback",r["url"]))
    seen=set(); out=[]
    for k,u in cand:
        if u in seen: continue
        seen.add(u); out.append((k,u))
    return ("generic",out[:6])
res={}
kc=collections.Counter(); dc=collections.Counter()
for d in dig:
    k,v=pick(d); res[d["cve"]]={"kind":k,"target":v}
    kc[k]+=1
    if k=="generic":
        if v: dc[urlparse(v[0][1]).netloc.lower()]+=1
        else: dc["NONE"]+=1
json.dump(res,open(S+"/work/resolve.json","w"),indent=1)
print(kc); print(dc.most_common(60))
