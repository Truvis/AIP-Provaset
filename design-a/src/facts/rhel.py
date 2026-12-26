import zstandard,re,sys,time
S='/tmp/claude-0/s/972188543131/scratchpad/'
pat=re.compile(rb'(?:openssh-server-0:8\.7p1-[0-9]+\.el9[\w.]{0,14}\.x86_64|postgresql-server-0:16\.[0-9]+-[\w.+]{0,60}\.x86_64|openssl-1:3\.[0-9.]+-[0-9]+\.el9[\w.]{0,14}\.x86_64)')
f=open(S+'cov-pipeline/feeds/rh-vex.tar.zst','rb'); r=zstandard.ZstdDecompressor().stream_reader(f)
seen={};buf=b'';t=time.time();n=0;cur=b''
nm=re.compile(rb'(cve-20\d\d-\d+)\.json\x00')
while True:
    b=r.read(8<<20)
    if not b: break
    n+=len(b); d=buf+b
    ev=[(m.start(),0,m[1]) for m in nm.finditer(d)]+[(m.start(),1,m[0]) for m in pat.finditer(d)]
    ev.sort()
    for _,k,v in ev:
        if k==0: cur=v
        else: seen.setdefault(v.decode(),set()).add(cur.decode().upper())
    buf=d[-200:]
    if time.time()-t>560: print('time',n>>30); break
import json; json.dump({k:sorted(v) for k,v in seen.items()},open('rhel.json','w'))
print(n>>30,'GB',len(seen),time.time()-t)
