# all open flaws of Debian 13 by what kind of package they sit in. Overlapping on purpose
import json,lzma,gzip,re,collections
u=json.load(open('universe.json')); un=u['un']
src={}; cur={}
for l in lzma.open('/tmp/claude-0/s/972188543131/scratchpad/simple/one/src/Packages.xz','rt'):
    if l=='\n':
        if cur: s=cur.get('Source',cur['Package']).split(' ')[0]; src.setdefault(s,[]).append(cur)
        cur={}
    elif not l.startswith(' '):
        k,_,v=l.rstrip('\n').partition(': '); 
        if k in('Package','Source','Section','Priority'): cur[k]=v
unit=set(); etc=set(); 
for l in gzip.open('dl/Contents-amd64.gz','rt',errors='replace'):
    p,_,w=l.rstrip('\n').rpartition(' '); p=p.strip()
    if re.match(r'(usr/)?lib/systemd/system/[^/]+\.(service|socket)$',p) or p.startswith('etc/init.d/'): t=unit
    elif p.startswith('etc/') and not p.startswith(('etc/init.d/','etc/default/','etc/apparmor.d','etc/logrotate.d')): t=etc
    else: continue
    for q in w.split(','): t.add(q.rsplit('/',1)[-1])
aux=re.compile(r'(-dev|-doc|-dbg|-dbgsym|-udeb|-common-dev|-docs|-examples|-tests?|-headers.*|-source)$')
C=collections.Counter(); S=collections.Counter(); none=0
for p,ids in un.items():
    if p=='linux': continue
    n=len(ids); C['all']+=n; S['all']+=1
    b=src.get(p)
    if not b: C['source not in the amd64 main list (contrib, non-free, other names)']+=n; S['source not in the amd64 main list (contrib, non-free, other names)']+=1; continue
    run=[x for x in b if not aux.search(x['Package'])]; names={x['Package'] for x in run}
    def add(k): C[k]+=n; S[k]+=1
    if len(names)>1: add('more than one program package: which one is installed matters')
    sec={x.get('Section','') for x in run}
    if any(re.match(r'lib(?!reoffice)',q) and s in('libs','oldlibs') for x in run for q,s in[(x['Package'],x.get('Section','').split('/')[-1])]): add('brings a library: who uses it matters')
    if names&unit: add('brings a service: does it run, and with what settings')
    if names&etc: add('brings settings below /etc')
    if any(s.split('/')[-1] in('python','perl','javascript','ruby','php','java','golang','rust','haskell','ocaml','r','lisp') for s in sec): add('module of a language: which program uses it matters')
    if not (names&unit) and len(names)==1 and not any(s.split('/')[-1] in('libs','python','perl','javascript','ruby','php','java','golang','rust') for s in sec): add('one program without a service: somebody has to start it')
for k,v in C.most_common(): print(v,S[k],k)
json.dump({k:[v,S[k]] for k,v in C.items()},open('dl/kinds.json','w'))
y=collections.Counter(i[:4] for v in un.values() for i in v); print(sorted(y.items())[-6:])
print('2026 kernel',sum(1 for i in un['linux'] if i.startswith('2026')))
# one day: tracker of 25 December against rows of 26 December
d=json.load(open('/tmp/claude-0/s/972188543131/scratchpad/cov-pipeline/feeds/debian-tracker.json'))
old={(p,c[4:]) for p,v in d.items() for c,x in v.items() if x['releases'].get('trixie',{}).get('status') in('open','undetermined')}
known={(p,c[4:]) for p,v in d.items() for c in v}
new={(p,i) for p,v in un.items() for i in v}
print('open rows new since the copy of 25 Dec 02:15',len(new-old),'of these not known at all then',len(new-known),'kernel',sum(1 for x in new-known if x[0]=='linux'),'distinct packages',len({x[0] for x in new-known}))
