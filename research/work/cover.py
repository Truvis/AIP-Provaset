import json,gzip,csv,io,re,sys,collections
W='/tmp/claude-0/s/972188543131/scratchpad/console-design-2/research'
o=json.load(open(W+'/work/ours_020d.json')); fx=set(o['fixed']); al=set(o['all'])
def rep(n,s): 
    s={x.replace('CVE-','') for x in s}; print(f"{n:42} total {len(s):6}  of {len(fx)} with a fix: {len(s&fx):6} ({100*len(s&fx)/len(fx):.2f}%)  of {len(al)} listed: {len(s&al)}"); return s
kev=json.load(open(W+'/dl/kev.json')); print(kev['catalogVersion'],kev['count'],list(kev['vulnerabilities'][0]))
K=rep('CISA KEV',[v['cveID'] for v in kev['vulnerabilities']])
R=rep('CISA KEV ransomware Known',[v['cveID'] for v in kev['vulnerabilities'] if v['knownRansomwareCampaignUse']=='Known'])
print(collections.Counter(v.get('forensicTriage') for v in kev['vulnerabilities']))
eu=json.load(open(W+'/dl/euvd_kev.json'))
rep('EUVD KEV all',[v['cveId'] for v in eu]); E=rep('EUVD: named by EU source',[v['cveId'] for v in eu if 'eukev_kev' in v['sources']]); print(' EU only, not in CISA:',len(E-K), sorted((E-K)&al))
with gzip.open(W+'/dl/epss.csv.gz','rt') as f:
    print(f.readline().strip()); ep={r['cve'][4:]:float(r['epss']) for r in csv.DictReader(f)}
rep('EPSS',ep); 
import statistics
print(' EPSS >=0.1 in fixed:',sum(ep.get(c,0)>=.1 for c in fx),'>=0.5',sum(ep.get(c,0)>=.5 for c in fx))
ms=json.load(open(W+'/dl/msf.json')); M=set()
for m in ms.values():
    for r in m.get('references',[]):
        if r.startswith('CVE-'): M.add(r)
M=rep('Metasploit (index)',M); X=set()
for m in ms.values():
    if m['type']=='exploit':
        X|={r for r in m.get('references',[]) if r.startswith('CVE-')}
rep('Metasploit, module type exploit',X)
N=set()
for l in open(W+'/dl/nuclei_cves.jsonl'):
    l=l.strip()
    if l:
        try: N.add(json.loads(l)['ID'])
        except Exception: pass
rep('Nuclei CVE templates',[n for n in N if re.match(r'CVE-\d{4}-\d+$',n)])
D=set()
for r in csv.DictReader(open('/tmp/claude-0/s/972188543131/scratchpad/07-exploit-intel-and-technical-detail-sources/edb/files_exploits.csv',errors='replace')):
    D|=set(re.findall(r'CVE-\d{4}-\d{4,}',r['codes'] or ''))
rep('Exploit-DB index',D)
F=[json.loads(l) for l in open(W+'/work/cve_facts.jsonl')]
S={f['id']:f['ssvc'] for f in F if 'ssvc' in f}
s1=rep('Vulnrichment SSVC (any)',S); 
for k in('active','poc','none'): rep(' SSVC Exploitation '+k,[i for i,v in S.items() if str(v.get('Exploitation')).lower()==k])
print(' automatable yes among fixed',sum(1 for i,v in S.items() if i in fx and v.get('Automatable')=='yes'))
A={i for i,v in S.items() if str(v.get('Exploitation')).lower()=='active'}
print(' SSVC active not in KEV (listed):',sorted((A-K)&al)[:30],len((A-K)&al)); print(' KEV in listed without SSVC active',len((K&al)-A))
rep('CNA reference tagged exploit',[f['id'] for f in F if f['cna_exploit_ref']]); rep('ADP reference tagged exploit',[f['id'] for f in F if f.get('adp_exploit_ref')])
rep('CNA exploits field',[f['id'] for f in F if f['cna_exploits']])
wild=[f for f in F if any(re.search(r'in the wild|actively exploited|been exploited|being exploited|exploitation (?:has|was|of this)',t,re.I) for t in f['cna_exploits'])]
rep('CNA exploits field speaks of the wild',[f['id'] for f in wild]); print([ (f['id'],f['cna_exploits'][0][:160]) for f in wild[:8]])
anyx={f['id'] for f in F if f['cna_exploit_ref'] or f.get('adp_exploit_ref')}|({x[4:] for x in M} if 0 else M)|{n[4:] for n in D}
rep('any public exploit reference (CVE rec, MSF, EDB)',anyx)
print('CNA-ADP names',collections.Counter(a for f in F for a in f.get('adp_exploit_ref',{})).most_common())
