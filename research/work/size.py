# Size of an extended signals file for all covered CVEs, with real values, one JSON line per CVE.
import json,csv,gzip,collections
W='/tmp/claude-0/s/972188543131/scratchpad/console-design-2/research/'
o=json.load(open(W+'work/ours_020d.json')); fx=set(o['all'])
ep={}
with gzip.open(W+'dl/epss.csv.gz','rt') as f:
    f.readline()
    for r in csv.DictReader(f): ep[r['cve'][4:]]=[float(r['epss']),float(r['percentile'])]
F={f['id']:f for f in map(json.loads,open(W+'work/cve_facts.jsonl'))}
K={v['cveID'][4:]:v for v in json.load(open(W+'dl/kev.json'))['vulnerabilities']}
C=collections.defaultdict(list)
for r in csv.DictReader(open(W+'dl/ctid_kev.csv',errors='replace')): C[r['capability_id'][4:]].append([r['mapping_type'][0],r['attack_object_id']])
def enc(ls): return '\n'.join(json.dumps(x,separators=(',',':')) for x in ls).encode()
ss=[];ex=[];sm=[]
for i in sorted(fx):
    s=F.get(i,{}).get('ssvc')
    if s: ss.append({'id':i,'e':s.get('Exploitation'),'a':s.get('Automatable'),'t':s.get('Technical Impact'),'on':s['ts']})
    if i in ep: ex.append({'id':i,'p':ep[i][0],'q':ep[i][1]})
    if i in K: sm.append({'id':i,'added':K[i]['dateAdded'],'due':K[i]['dueDate'],'ransomware':K[i]['knownRansomwareCampaignUse']=='Known','triage':K[i]['forensicTriage'],'notes':K[i]['notes'],'name':K[i]['vulnerabilityName'],'text':K[i]['shortDescription'],'action':K[i]['requiredAction'],'attack':C.get(i,[])})
for n,l in (('ssvc',ss),('epss',ex),('exploited',sm)):
    b=enc(l); print(n,len(l),'raw',len(b),'gz',len(gzip.compress(b,9)))
