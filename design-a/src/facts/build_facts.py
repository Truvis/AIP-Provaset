# Facts for the sample: every public CVE of the versions that the sample machines have, and the newest safe version.
import json,re,gzip,sys,os
os.chdir(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0,os.getcwd())
import prod
S='/tmp/claude-0/s/972188543131/scratchpad/'
L={}  # key -> [(cve, fixed 1/0)]
deb=json.load(open('deb12.json')); ub=json.load(open('ubuntu.json')); raw=json.load(open('../other_raw.json'))
for k,p in [('openssh-signal-handler','openssh'),('rsync','rsync'),('glibc-deb12','glibc'),('krb5-deb12','krb5'),('systemd-deb12','systemd'),('java-17','openjdk-17')]: L[k]=[(f[0],1) for f in deb[p]['fixed'] if f[0].startswith('CVE')]
for k,p in [('sudo-chroot','sudo'),('nginx','nginx'),('openssl-ubuntu','openssl'),('curl-ubuntu','curl'),('python-ubuntu','python3.12'),('libxml2-ubuntu','libxml2'),('vim-ubuntu','vim')]: L[k]=[(i,1) for i,f in ub[p] if f and i.startswith('CVE')]
h=lambda *a:prod.hit(*a)
L['fortios-ssl-vpn']=[(x[0],0 if x[4]=='7.4.13' and x[3]=='<=' else 1) for x in h(('FortiOS','Fortinet FortiOS'),'7.4.2',(7,4))]
L['tomcat']=[(x[0],1) for x in h(('Apache Tomcat',),'9.0.80',(9,0))]
L['postgresql']=[(x[0],1) for x in h(('PostgreSQL',),'16.6',(16,))]
L['7zip']=[(x[0],1) for x in h(('7-Zip',),'23.01',None)]+[(i,1) for i in ('CVE-2025-0411','CVE-2025-11001','CVE-2025-11002')]
L['notepad']=[(x[0],1) for x in h(('notepad-plus-plus','Notepad++'),'8.6.4',None)]+[('CVE-2025-49144',1)]
L['windows-server-2022']=[(i,1) for i in raw['win']['srv']]; L['windows-11']=[(i,1) for i in raw['win']['w11']]
es=[]
for l in open('esx.jsonl'):
    j=json.loads(l)
    for a in j['containers']['cna'].get('affected',[]):
        if 'ESX' not in a.get('product','') or 'Foundation' in a['product']: continue
        for v in a.get('versions',[]):
            m=re.match(r'ESXi80U\w+-(\d+)',v.get('lessThan') or '')
            if m and int(m[1])>23305546: es.append((j['cveMetadata']['cveId'],1))
L['esxi']=sorted(set(es))
if os.path.exists('rhel.json'):
    r=json.load(open('rhel.json'))
    def rel(s): return tuple(int(x) for x in re.findall(r'\d+',s.split('0:')[-1].split('.el9')[0])),tuple(int(x) for x in re.findall(r'\d+',s.split('.el9')[1].split('.x86')[0]))
    o={k:v for k,v in r.items() if k.startswith('openssh')}
    print(sorted(o,key=rel)[-6:])
    inst=((8,7,1,43),()); L['openssh-rhel']=sorted({(c,1) for k,v in o.items() if rel(k)>inst for c in v})
    print('ossh',len(L['openssh-rhel']),sorted([k for k in r if k.startswith('openssl')],key=lambda s:tuple(map(int,re.findall(r'\d+',s))))[-6:],sorted([k for k in r if k.startswith('postgres')])[-4:])
want={i for v in L.values() for i,_ in v}|set(json.dumps([]))
C={}
with gzip.open(S+'ways-fix/src/cve-full.jsonl.gz','rt') as f:
    for line in f:
        m=re.search(r'"cveId":\s*"(CVE-[\d-]+)"',line[:700])
        if not m or m[1] not in want: continue
        j=json.loads(line);c=j['containers'];cna=c.get('cna',{})
        if j['cveMetadata'].get('state')=='REJECTED': continue
        sc=[];kev=''
        for p in [cna]+c.get('adp',[]):
            for x in p.get('metrics',[]):
                for k,y in x.items():
                    if k.startswith('cvssV'): sc.append(y.get('baseScore'))
                    if k=='other' and y.get('type')=='kev': kev=y['content'].get('dateAdded','')
        d=re.sub(r'\s+',' ',next((q['value'] for q in cna.get('descriptions',[]) if q.get('lang','').startswith('en')),''))
        C[m[1]]={'t':re.sub(r'\s+',' ',cna.get('title') or ''),'d':d[:330],'s':max(sc) if sc else 0,'k':kev,'p':j['cveMetadata'].get('datePublished','')[:10]}
for k in L: 
    seen=set(); L[k]=[x for x in L[k] if x[0] in C and not (x[0] in seen or seen.add(x[0]))]; print(k,len(L[k]),'kev',[i for i,_ in L[k] if C[i]['k']],'top',max((C[i]['s'] for i,_ in L[k]),default=0))
json.dump({'lists':L,'cve':C},open('../facts.json','w'))
