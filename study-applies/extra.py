import json,collections
F=json.load(open('dl/flaws.json')); O=[r for r in F if r['answer']=='open here']; N=[r for r in F if r['answer']=='not here']
shut={'userns','ipvs','wpan','iouring','mptcp','sctp','can','l2tp'}
s=[r for r in O if r.get('door') in shut or r['cve']=='CVE-2026-106585']; print('open',len(O),'shut by settings',len(s),'fixed upstream',sum(bool(r.get('fixed_upstream_in')) for r in O),'left after both',sum(1 for r in O if r not in s and not r.get('fixed_upstream_in')),'left after update only',sum(1 for r in O if not r.get('fixed_upstream_in')))
print('left after both',[(r['cve'],r['door'],r['title'][:60],r['severity']) for r in O if r not in s and not r.get('fixed_upstream_in')])
today={'package-files','kernel-build','kernel-modules','kernel-settings','build','sshd','running'}
t=[r for r in N if r['facts'][0] in today and r.get('door') not in('selinux','hugetlb')]; print('not here with facts read today',len(t),'of',len(N))
print('conditions for not here: kernel',len({(r['door'],r['facts'][0]) for r in N if r['package']=='linux'}),'other',len({(r['package'],r['facts'][0],r['kind']) for r in N if r['package']!='linux'}))
print('conditions for all: kernel',len({(r['door'],r['facts'][0]) for r in F if r['package']=='linux'}),'other',len({(r['package'],r['facts'][0],r['kind']) for r in F if r['package']!='linux'}))
P=collections.defaultdict(collections.Counter)
for r in F: P[r['package'].split(' ')[0]][r['answer']]+=1
b=collections.Counter('yes' if c['open here'] else 'not checked' if c['not known'] else 'only if' if c['only if'] else 'none' for c in P.values()); print(len(P),b,[p for p,c in P.items() if set(c)=={'not here'}])
print('tried in VM',sum(1 for r in N if r.get('door') in('bpf','perf','trace') or (r.get('door')=='service' and 'tipc' in r['read'])))
print('severity open',collections.Counter(r['severity'] for r in O)); print('high open',[(r['cve'],r['title'],r.get('door')) for r in O if r['severity']=='high'])
print('high/critical all',collections.Counter(r['answer'] for r in F if r['severity'] in('high','critical')))
print('curl one read',sum(1 for r in F if r['cve'][4:] in '2026-107928 2026-111480 2026-125700 2026-18924 2026-86409 2026-87865 2026-8932 2026-9079 2026-9080 2026-92388 2026-92389 2026-92391'.split()))
print('2026 ids other packages',sum(1 for r in F if r['package']!='linux' and r['cve'].startswith('CVE-2026')))
print('changed',collections.Counter((r['before'],r['answer']) for r in F if r['before']!=r['answer']), 'right answer but other reason or longer reading',sum(1 for r in F if r['before']==r['answer'] and (r.get('changed') or r.get('also_read') or r.get('settled'))))
